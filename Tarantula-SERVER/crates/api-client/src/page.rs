//! Shapes shared by many operations: the page, the versioned resource, the accepted work, and the two
//! helpers that walk them (`Pager`, `poll_until`). None of them decides anything: the cursor stays opaque,
//! the final states of a poll come from the caller.

use std::{collections::HashSet, marker::PhantomData, time::Duration};

use serde::{Deserialize, Serialize};
use tokio::time::{Instant, sleep};

use crate::{
    error::{Error, Malformed},
    idempotency::Revision,
};

/// A page of a keyset list: `cursor` is opaque (never interpreted), `limit` is 1 to 100.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Page<T> {
    pub data: Vec<T>,
    pub next_cursor: Option<String>,
}

/// The `cursor` and `limit` of a list without other filters.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PageQuery {
    pub cursor: Option<String>,
    pub limit: Option<i64>,
}

impl PageQuery {
    pub(crate) fn pairs(&self) -> Vec<(&'static str, String)> {
        let mut pairs = Vec::new();
        if let Some(cursor) = &self.cursor {
            pairs.push(("cursor", cursor.clone()));
        }
        if let Some(limit) = self.limit {
            pairs.push(("limit", limit.to_string()));
        }
        pairs
    }
}

/// A resource and the `ETag` it came with: the revision to quote in `If-Match`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Versioned<T> {
    pub value: T,
    pub etag: Revision,
}

/// `202 Accepted`: the SERVER took the work and answered with a receipt. It is NOT done: the client never
/// waits for it nor presents it as finished.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Accepted<T> {
    pub receipt: T,
    /// The `Location` of the resource that shows the progress, when the SERVER sent one.
    pub location: Option<String>,
}

/// PROVISIONAL (06-T3): the most items `Pager` hands out before it stops and says so.
pub const DEFAULT_MAX_ITEMS: usize = 10_000;

/// Walks the pages of a list by `next_cursor`, up to `max_items` items. When it stops because of the
/// ceiling it sets `truncated()`: the caller must show that (the CLI exits with 13); nothing is dropped
/// without saying so. A cursor that comes back (a server that does not advance) is a malformed answer, not
/// an endless loop.
pub struct Pager<T, F> {
    fetch: F,
    next: Option<Option<String>>,
    seen: HashSet<String>,
    delivered: usize,
    max_items: usize,
    truncated: bool,
    _item: PhantomData<fn() -> T>,
}

impl<T, F> Pager<T, F>
where
    F: AsyncFnMut(Option<String>) -> Result<Page<T>, Error>,
{
    /// `fetch` gets the cursor (`None` for the first page) and returns that page.
    pub fn new(fetch: F, max_items: usize) -> Self {
        Self {
            fetch,
            next: Some(None),
            seen: HashSet::new(),
            delivered: 0,
            max_items,
            truncated: false,
            _item: PhantomData,
        }
    }

    /// The next page's items, `None` when the list ended (or the ceiling stopped it: see `truncated`).
    pub async fn next_page(&mut self) -> Result<Option<Vec<T>>, Error> {
        let Some(cursor) = self.next.take() else {
            return Ok(None);
        };
        if self.delivered >= self.max_items {
            self.truncated = true;
            return Ok(None);
        }
        let page = (self.fetch)(cursor).await?;
        // A page with nothing in it that still names a next page does not advance: a malformed answer, not a walk
        // that goes on for as long as the server likes (the cursors of such a server can all be different).
        if page.data.is_empty() && page.next_cursor.is_some() {
            return Err(Error::MalformedResponse(Malformed::EmptyPageWithCursor));
        }
        let mut data = page.data;
        let room = self.max_items - self.delivered;
        if data.len() > room {
            data.truncate(room);
            self.truncated = true;
        } else if let Some(cursor) = page.next_cursor {
            if !self.seen.insert(cursor.clone()) {
                return Err(Error::MalformedResponse(Malformed::CursorLoop));
            }
            self.next = Some(Some(cursor));
        }
        self.delivered += data.len();
        Ok(Some(data))
    }

    /// `true` when the list had more than `max_items` items and the rest was not read.
    pub fn truncated(&self) -> bool {
        self.truncated
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Collected<T> {
    pub items: Vec<T>,
    pub truncated: bool,
}

/// Every item of a list, up to `max_items` (`DEFAULT_MAX_ITEMS` is a good default).
pub async fn collect_pages<T, F>(fetch: F, max_items: usize) -> Result<Collected<T>, Error>
where
    F: AsyncFnMut(Option<String>) -> Result<Page<T>, Error>,
{
    let mut pager = Pager::new(fetch, max_items);
    let mut items = Vec::new();
    while let Some(page) = pager.next_page().await? {
        items.extend(page);
    }
    Ok(Collected {
        items,
        truncated: pager.truncated(),
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Polled<T> {
    /// The caller's test says the state is final.
    Done(T),
    /// The time ran out; this is the last state seen.
    TimedOut(T),
}

/// Reads a state every `interval` until `is_final` says so or `timeout` passes. It only observes: the final
/// states come from the SERVER's vocabulary through the caller, and nothing is ever inferred.
pub async fn poll_until<T, F>(
    interval: Duration,
    timeout: Duration,
    mut fetch: F,
    is_final: impl Fn(&T) -> bool,
) -> Result<Polled<T>, Error>
where
    F: AsyncFnMut() -> Result<T, Error>,
{
    let end = Instant::now() + timeout;
    loop {
        let state = fetch().await?;
        if is_final(&state) {
            return Ok(Polled::Done(state));
        }
        if Instant::now() + interval > end {
            return Ok(Polled::TimedOut(state));
        }
        sleep(interval).await;
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    /// Three pages of two items, cursors "c1", "c2".
    fn script(calls: &Cell<usize>, cursor: Option<String>) -> Result<Page<u32>, Error> {
        calls.set(calls.get() + 1);
        Ok(match cursor.as_deref() {
            None => Page {
                data: vec![1, 2],
                next_cursor: Some("c1".into()),
            },
            Some("c1") => Page {
                data: vec![3, 4],
                next_cursor: Some("c2".into()),
            },
            Some("c2") => Page {
                data: vec![5, 6],
                next_cursor: None,
            },
            Some(other) => panic!("unexpected cursor {other}"),
        })
    }

    #[tokio::test]
    async fn every_page_is_read_without_repeating_or_skipping() {
        let calls = Cell::new(0);
        let all = collect_pages(async |cursor| script(&calls, cursor), 100)
            .await
            .unwrap();
        assert_eq!(all.items, vec![1, 2, 3, 4, 5, 6]);
        assert!(!all.truncated);
        assert_eq!(calls.get(), 3);
    }

    #[tokio::test]
    async fn the_ceiling_is_reported_and_never_silent() {
        // Mid-page: the extra items are cut and the flag is set.
        let calls = Cell::new(0);
        let cut = collect_pages(async |cursor| script(&calls, cursor), 3)
            .await
            .unwrap();
        assert_eq!(cut.items, vec![1, 2, 3]);
        assert!(cut.truncated);
        // Exactly at a page boundary with more to read: still truncated, and the next page is not fetched.
        let calls = Cell::new(0);
        let edge = collect_pages(async |cursor| script(&calls, cursor), 4)
            .await
            .unwrap();
        assert_eq!(edge.items, vec![1, 2, 3, 4]);
        assert!(edge.truncated);
        assert_eq!(calls.get(), 2);
        // Control: the ceiling equal to the total, with the list ended, is not a truncation.
        let calls = Cell::new(0);
        let whole = collect_pages(async |cursor| script(&calls, cursor), 6)
            .await
            .unwrap();
        assert_eq!(whole.items.len(), 6);
        assert!(!whole.truncated);
    }

    #[tokio::test]
    async fn a_cursor_that_comes_back_is_an_error_not_a_loop() {
        let result = collect_pages(
            async |_cursor| -> Result<Page<u32>, Error> {
                Ok(Page {
                    data: vec![1],
                    next_cursor: Some("same".into()),
                })
            },
            100,
        )
        .await;
        assert!(matches!(
            result,
            Err(Error::MalformedResponse(Malformed::CursorLoop))
        ));
    }

    #[tokio::test]
    async fn an_empty_page_that_names_a_next_page_is_an_error_and_an_empty_last_page_is_fine() {
        // The server never advances and changes the cursor each time: every cursor is new, every page is empty.
        let calls = Cell::new(0);
        let result = collect_pages(
            async |_cursor| -> Result<Page<u32>, Error> {
                calls.set(calls.get() + 1);
                // (Bounded, so that a walk that does not stop fails the assertion below instead of hanging.)
                Ok(Page {
                    data: vec![],
                    next_cursor: (calls.get() < 5).then(|| format!("c{}", calls.get())),
                })
            },
            100,
        )
        .await;
        assert!(
            matches!(
                result,
                Err(Error::MalformedResponse(Malformed::EmptyPageWithCursor))
            ),
            "{result:?}"
        );
        assert_eq!(calls.get(), 1, "it stops at the first empty page");
        // The control: an empty list with no cursor is simply an empty list.
        let empty = collect_pages(
            async |_cursor| -> Result<Page<u32>, Error> {
                Ok(Page {
                    data: vec![],
                    next_cursor: None,
                })
            },
            100,
        )
        .await
        .unwrap();
        assert!(empty.items.is_empty() && !empty.truncated);
    }

    #[tokio::test]
    async fn an_error_in_a_page_stops_the_walk() {
        let calls = Cell::new(0);
        let result = collect_pages(
            async |cursor| {
                if cursor.as_deref() == Some("c1") {
                    Err(Error::Redirect { status: 302 })
                } else {
                    script(&calls, cursor)
                }
            },
            100,
        )
        .await;
        assert!(matches!(result, Err(Error::Redirect { .. })));
    }

    #[tokio::test]
    async fn polling_stops_at_a_final_state_or_when_time_runs_out() {
        let count = Cell::new(0);
        let done = poll_until(
            Duration::from_millis(1),
            Duration::from_secs(5),
            async || {
                count.set(count.get() + 1);
                Ok(count.get())
            },
            |n| *n == 3,
        )
        .await
        .unwrap();
        assert_eq!(done, Polled::Done(3));
        let never = poll_until(
            Duration::from_millis(5),
            Duration::from_millis(20),
            async || Ok("running"),
            |state| *state == "done",
        )
        .await
        .unwrap();
        assert_eq!(never, Polled::TimedOut("running"));
    }
}

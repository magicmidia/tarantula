//! Operations of the `search` area (07-T15).

use crate::{
    client::{Call, Client},
    error::Result,
    models::*,
    operations,
};

impl Client {
    /// Search assets, organizations and users the caller can already read (07-T15, DEC-134).
    pub async fn search_global(&self, query: &SearchGlobalQuery) -> Result<SearchResultPage> {
        let call = Call::new(&operations::SEARCH_GLOBAL).query(query.pairs());
        self.json(call).await
    }
}

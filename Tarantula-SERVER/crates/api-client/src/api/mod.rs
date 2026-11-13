//! One method of `Client` per operation of the OpenAPI, grouped by area (the files of this folder).
//! Each method only assembles a `Call` (route, query, `If-Match`, body) and picks how the answer is read.

mod agents;
mod alerts;
mod assets;
mod audit;
mod auth;
mod automation;
mod changes;
mod collections;
mod credentials;
mod discovery;
mod git;
mod grants;
mod instance;
mod notifications;
mod organizations;
mod policies;
mod problem_reports;
mod retention;
mod schedules;
mod search;
mod service_accounts;
mod sites;
mod terminal;
mod topology;
mod users;

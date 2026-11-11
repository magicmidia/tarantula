//! Operations of the `problem_reports` area.
#![allow(clippy::too_many_arguments)]

use crate::{
    client::{Call, Client, Download},
    error::Result,
    models::*,
    operations,
    page::{Accepted, PageQuery},
};

impl Client {
    /// List the problem reports you may read (04-T11).
    pub async fn list_problem_reports(
        &self,
        organization_id: &str,
        query: &PageQuery,
    ) -> Result<ProblemReportPage> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_PROBLEM_REPORTS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Generate a sanitized diagnostic package (04-T11).
    ///
    /// `202`: the work was accepted, not done.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn create_problem_report(
        &self,
        organization_id: &str,
        body: &ProblemReportRequest,
    ) -> Result<Accepted<ProblemReport>> {
        let path = [organization_id];
        let call = Call::new(&operations::CREATE_PROBLEM_REPORT)
            .path(&path)
            .json(body)?;
        self.accepted(call).await
    }

    /// The state of one problem report (04-T11).
    pub async fn get_problem_report(
        &self,
        organization_id: &str,
        report_id: &str,
    ) -> Result<ProblemReport> {
        let path = [organization_id, report_id];
        let call = Call::new(&operations::GET_PROBLEM_REPORT).path(&path);
        self.json(call).await
    }

    /// Download the package of a problem report (04-T11).
    pub async fn download_problem_report(
        &self,
        organization_id: &str,
        report_id: &str,
    ) -> Result<Download> {
        let path = [organization_id, report_id];
        let call = Call::new(&operations::DOWNLOAD_PROBLEM_REPORT).path(&path);
        self.open(call).await
    }
}

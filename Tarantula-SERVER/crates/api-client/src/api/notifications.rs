//! Operations of the `notifications` area.
#![allow(clippy::too_many_arguments)]

use crate::{
    client::{Call, Client},
    error::Result,
    idempotency::Revision,
    models::*,
    operations,
    page::Versioned,
};

impl Client {
    /// The notification channels of an organization (04-T9).
    pub async fn list_notification_channels(
        &self,
        organization_id: &str,
    ) -> Result<NotificationChannelPage> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_NOTIFICATION_CHANNELS).path(&path);
        self.json(call).await
    }

    /// Create a notification channel (04-T9).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn create_notification_channel(
        &self,
        organization_id: &str,
        body: &NotificationChannelInput,
    ) -> Result<Versioned<NotificationChannel>> {
        let path = [organization_id];
        let call = Call::new(&operations::CREATE_NOTIFICATION_CHANNEL)
            .path(&path)
            .json(body)?;
        self.versioned(call).await
    }

    /// One notification channel (04-T9).
    pub async fn get_notification_channel(
        &self,
        organization_id: &str,
        channel_id: &str,
    ) -> Result<Versioned<NotificationChannel>> {
        let path = [organization_id, channel_id];
        let call = Call::new(&operations::GET_NOTIFICATION_CHANNEL).path(&path);
        self.versioned(call).await
    }

    /// Replace a notification channel (04-T9).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn replace_notification_channel(
        &self,
        organization_id: &str,
        channel_id: &str,
        revision: &Revision,
        body: &NotificationChannelInput,
    ) -> Result<Versioned<NotificationChannel>> {
        let path = [organization_id, channel_id];
        let call = Call::new(&operations::REPLACE_NOTIFICATION_CHANNEL)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// Delete a notification channel (04-T9).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn delete_notification_channel(
        &self,
        organization_id: &str,
        channel_id: &str,
        revision: &Revision,
    ) -> Result<()> {
        let path = [organization_id, channel_id];
        let call = Call::new(&operations::DELETE_NOTIFICATION_CHANNEL)
            .path(&path)
            .if_match(revision);
        self.nothing(call).await
    }

    /// Send a test message through a channel (04-T9).
    pub async fn test_notification_channel(
        &self,
        organization_id: &str,
        channel_id: &str,
    ) -> Result<TestNotificationChannelResponse> {
        let path = [organization_id, channel_id];
        let call = Call::new(&operations::TEST_NOTIFICATION_CHANNEL).path(&path);
        self.json(call).await
    }

    /// The notification rules of an organization (04-T9).
    pub async fn list_notification_rules(
        &self,
        organization_id: &str,
    ) -> Result<NotificationRulePage> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_NOTIFICATION_RULES).path(&path);
        self.json(call).await
    }

    /// Create a notification rule (04-T9).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn create_notification_rule(
        &self,
        organization_id: &str,
        body: &NotificationRuleInput,
    ) -> Result<Versioned<NotificationRule>> {
        let path = [organization_id];
        let call = Call::new(&operations::CREATE_NOTIFICATION_RULE)
            .path(&path)
            .json(body)?;
        self.versioned(call).await
    }

    /// Replace a notification rule (04-T9).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn replace_notification_rule(
        &self,
        organization_id: &str,
        rule_id: &str,
        revision: &Revision,
        body: &NotificationRuleInput,
    ) -> Result<Versioned<NotificationRule>> {
        let path = [organization_id, rule_id];
        let call = Call::new(&operations::REPLACE_NOTIFICATION_RULE)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// Delete a notification rule (04-T9).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn delete_notification_rule(
        &self,
        organization_id: &str,
        rule_id: &str,
        revision: &Revision,
    ) -> Result<()> {
        let path = [organization_id, rule_id];
        let call = Call::new(&operations::DELETE_NOTIFICATION_RULE)
            .path(&path)
            .if_match(revision);
        self.nothing(call).await
    }

    /// The deliveries of the notifications, newest first (04-T9).
    pub async fn list_notification_deliveries(
        &self,
        organization_id: &str,
        query: &ListNotificationDeliveriesQuery,
    ) -> Result<NotificationDeliveryPage> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_NOTIFICATION_DELIVERIES)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// Resend a dead delivery (04-T9).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn retry_notification_delivery(
        &self,
        organization_id: &str,
        delivery_id: &str,
    ) -> Result<NotificationDelivery> {
        let path = [organization_id, delivery_id];
        let call = Call::new(&operations::RETRY_NOTIFICATION_DELIVERY).path(&path);
        self.json(call).await
    }

    /// The bell, the notifications of the caller, newest first (04-T10).
    pub async fn list_notifications(
        &self,
        organization_id: &str,
        query: &ListNotificationsQuery,
    ) -> Result<UserNotificationPage> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_NOTIFICATIONS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// The unread notifications of the caller by severity (04-T10).
    pub async fn get_unread_notification_count(
        &self,
        organization_id: &str,
    ) -> Result<UnreadNotificationCount> {
        let path = [organization_id];
        let call = Call::new(&operations::GET_UNREAD_NOTIFICATION_COUNT).path(&path);
        self.json(call).await
    }

    /// Mark the caller's unread notifications as read (04-T10).
    pub async fn read_all_notifications(
        &self,
        organization_id: &str,
        body: &ReadAllNotificationsInput,
    ) -> Result<ReadAllNotificationsResult> {
        let path = [organization_id];
        let call = Call::new(&operations::READ_ALL_NOTIFICATIONS)
            .path(&path)
            .json(body)?;
        self.json(call).await
    }

    /// Mark one notification of the caller as read (04-T10).
    pub async fn read_notification(
        &self,
        organization_id: &str,
        notification_id: &str,
    ) -> Result<UserNotification> {
        let path = [organization_id, notification_id];
        let call = Call::new(&operations::READ_NOTIFICATION).path(&path);
        self.json(call).await
    }

    /// The hosts a webhook may reach, for the whole installation (04-T9, P-43).
    pub async fn list_notification_destinations(&self) -> Result<NotificationDestinationPage> {
        let call = Call::new(&operations::LIST_NOTIFICATION_DESTINATIONS);
        self.json(call).await
    }

    /// Add a host to the list of destinations (04-T9, P-43).
    pub async fn create_notification_destination(
        &self,
        body: &NotificationDestinationInput,
    ) -> Result<Versioned<NotificationDestination>> {
        let call = Call::new(&operations::CREATE_NOTIFICATION_DESTINATION).json(body)?;
        self.versioned(call).await
    }

    /// Replace an entry of the list of destinations (04-T9).
    pub async fn replace_notification_destination(
        &self,
        destination_id: &str,
        revision: &Revision,
        body: &NotificationDestinationInput,
    ) -> Result<Versioned<NotificationDestination>> {
        let path = [destination_id];
        let call = Call::new(&operations::REPLACE_NOTIFICATION_DESTINATION)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// Remove an entry from the list of destinations (04-T9).
    pub async fn delete_notification_destination(
        &self,
        destination_id: &str,
        revision: &Revision,
    ) -> Result<()> {
        let path = [destination_id];
        let call = Call::new(&operations::DELETE_NOTIFICATION_DESTINATION)
            .path(&path)
            .if_match(revision);
        self.nothing(call).await
    }
}

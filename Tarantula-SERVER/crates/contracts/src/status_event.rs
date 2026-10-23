use serde::{Deserialize, Serialize};

const PREFIX: &[u8] = b"TARANTULA_AGENT_STATUS_V1\n";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservedStatus {
    Reachable,
    Unreachable,
    Degraded,
    AuthFailed,
    CollectionFailed,
}

impl ObservedStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reachable => "reachable",
            Self::Unreachable => "unreachable",
            Self::Degraded => "degraded",
            Self::AuthFailed => "auth_failed",
            Self::CollectionFailed => "collection_failed",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentStatusEvent {
    pub asset_id: String,
    pub status: ObservedStatus,
}

#[derive(Debug)]
pub enum StatusEventError {
    Malformed(serde_json::Error),
    InvalidAssetId,
}

impl AgentStatusEvent {
    pub fn encode(&self) -> Result<Vec<u8>, StatusEventError> {
        self.validate_asset_id()?;
        let json = serde_json::to_vec(self).map_err(StatusEventError::Malformed)?;
        let mut payload = Vec::with_capacity(PREFIX.len() + json.len());
        payload.extend_from_slice(PREFIX);
        payload.extend_from_slice(&json);
        Ok(payload)
    }

    /// Returns `Ok(None)` for other opaque AGENT event payload types.
    pub fn decode(payload: &[u8]) -> Result<Option<Self>, StatusEventError> {
        let Some(json) = payload.strip_prefix(PREFIX) else {
            return Ok(None);
        };
        let event: Self = serde_json::from_slice(json).map_err(StatusEventError::Malformed)?;
        event.validate_asset_id()?;
        Ok(Some(event))
    }

    fn validate_asset_id(&self) -> Result<(), StatusEventError> {
        if self.asset_id.is_empty()
            || self.asset_id.len() > 64
            || !self
                .asset_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(StatusEventError::InvalidAssetId);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_event_round_trips_with_a_fixed_versioned_prefix() {
        let event = AgentStatusEvent {
            asset_id: "asset-123".to_owned(),
            status: ObservedStatus::AuthFailed,
        };
        let payload = event.encode().unwrap();
        assert_eq!(AgentStatusEvent::decode(&payload).unwrap(), Some(event));
    }

    #[test]
    fn unrelated_event_payloads_remain_opaque() {
        assert_eq!(AgentStatusEvent::decode(b"arbitrary event").unwrap(), None);
    }

    #[test]
    fn malformed_status_events_fail_closed() {
        let mut payload = PREFIX.to_vec();
        payload.extend_from_slice(br#"{"asset_id":"asset-123","status":"unknown"}"#);
        assert!(AgentStatusEvent::decode(&payload).is_err());
    }
}

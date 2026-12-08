use crate::rules::{make_finding, Finding};
use crate::target::{assert_public_url, transport_name, FixedResolver, ScanLimits, Target, TargetError};

pub struct Client {
    pub transport: String,
}

pub fn open_client(target: &Target, allow_private: bool) -> Result<Client, TargetError> {
    if let Target::Http(http) = target {
        let resolver = FixedResolver { addresses: vec!["1.1.1.1".into()] };
        assert_public_url(&http.url, allow_private, &resolver)?;
    }
    Ok(Client { transport: transport_name(target).into() })
}

pub fn run_bounded<F>(target: &Target, limits: ScanLimits, allow_private: bool, body: F) -> Vec<Finding>
where
    F: FnOnce(&Client) -> Vec<Finding>,
{
    let secrets = crate::target::secret_values(target);
    if limits.startup <= 0.0 {
        return vec![scan_error(&format!("server startup exceeded {:.0}s", limits.startup))];
    }
    let client = match open_client(target, allow_private) {
        Ok(client) => client,
        Err(error) => {
            let message = match error {
                TargetError::Config(text) | TargetError::Private(text) | TargetError::ActiveRefused(text) => text,
            };
            return vec![scan_error(&crate::target::scrub(&format!("scan failed: {message}"), &secrets))];
        }
    };
    if limits.scan <= 0.0 {
        return vec![scan_error(&format!("scan exceeded {:.0}s", limits.scan))];
    }
    body(&client)
}

fn scan_error(reason: &str) -> Finding {
    make_finding("scan_error", "scan_error", reason, None)
}

//! Exercise an isolated test issuer or a dedicated DEV test account.
//! Never print environment values, request/response bodies or headers.
use std::{env, fs, process::ExitCode};
use yaaf_id_client::BackchannelClient;
use zeroize::Zeroizing;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    if smoke().await.is_ok() {
        println!("Signed policy, positive introspection and inactive token checks passed.");
        ExitCode::SUCCESS
    } else {
        eprintln!("Backchannel smoke check failed.");
        ExitCode::FAILURE
    }
}

async fn smoke() -> Result<(), Box<dyn std::error::Error>> {
    let origin = env::var("ORIGIN")?;
    let audience = env::var("AUDIENCE")?;
    let id = env::var("KEY_ID")?;
    let key = Zeroizing::new(env::var("KEY_BASE64")?);
    let token = Zeroizing::new(env::var("ACCESS_TOKEN")?);
    let client = match env::var_os("CA_FILE") {
        Some(file) => {
            BackchannelClient::with_root_pem(&origin, &audience, &id, &key, &fs::read(file)?)?
        }
        None => BackchannelClient::new(&origin, &audience, &id, &key)?,
    };
    let policy = client.policy().await?;
    if policy["require_issuance_proof"] != true
        || policy["audience"] != audience
        || policy["issuer"].as_str().map(|s| s.trim_end_matches('/'))
            != Some(origin.trim_end_matches('/'))
    {
        return Err("policy".into());
    }
    let valid = client.introspect(&token).await?;
    if valid["active"] != true || valid["yml_issuance_verified"] != true {
        return Err("positive".into());
    }
    if client.introspect("synthetic.invalid.token").await?["active"] != false {
        return Err("negative".into());
    }
    Ok(())
}

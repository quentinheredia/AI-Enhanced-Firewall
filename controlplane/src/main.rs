//! control-api: the part of the control plane that sensors talk to.
//!
//! It hands out bundles that somebody else signed and stores what sensors report. It holds
//! no signing key, and its database role cannot write rules or models, so
//! taking it over does not allow anyone to change a sensor's policy.
#![forbid(unsafe_code)]

mod admin;
mod db;
mod flows;
mod server;
mod wazuh;

use control_api::{describe, Options, Res};

const USAGE: &str = "usage:
  control-api serve --cert PEM --key PEM --client-ca PEM [--listen ADDR:PORT] [--wazuh-level N]
  control-api register --name NAME --arch ARCH --backend ebpf|nftables [--group NAME] SENSOR.pem
  control-api token --name NAME --arch ARCH --backend ebpf|nftables --by PERSON [--group NAME]
  control-api wazuh-token --name MANAGER --by PERSON
  control-api alerts
  control-api ack --by PERSON ALERT
  control-api cover --by PERSON NETWORK
  control-api uncover NETWORK
  control-api review
  control-api label --by PERSON --as malicious|harmless|unknown FLOW[,FLOW...]
  control-api train --by PERSON [--group NAME]
  control-api models
  control-api publish --keys DIR --by PERSON FILE.bundle

DATABASE_URL says where PostgreSQL is; DATABASE_PASSWORD_FILE may hold the password.
Roles: ngfw_gateway for serve, ngfw_signer for publish, ngfw_api for the others.";

async fn run() -> Res<()> {
    let mut args = std::env::args().skip(1);
    let command = args.next().unwrap_or_default();
    match command.as_str() {
        "serve" => {
            server::serve(&Options::parse(
                args,
                &["cert", "key", "client-ca", "listen", "wazuh-level"],
            )?)
            .await
        }
        "register" => admin::register(&Options::parse(args, &["name", "arch", "backend", "group"])?).await,
        "token" => {
            admin::token(&Options::parse(
                args,
                &["name", "arch", "backend", "group", "by"],
            )?)
            .await
        }
        "wazuh-token" => admin::wazuh_token(&Options::parse(args, &["name", "by"])?).await,
        "alerts" => admin::alerts().await,
        "ack" => admin::acknowledge(&Options::parse(args, &["by"])?).await,
        "cover" => admin::cover(&Options::parse(args, &["by"])?, true).await,
        "uncover" => admin::cover(&Options::parse(args, &[])?, false).await,
        "review" => admin::review().await,
        "label" => admin::label(&Options::parse(args, &["by", "as"])?).await,
        "train" => admin::train(&Options::parse(args, &["by", "group"])?).await,
        "models" => admin::models().await,
        "publish" => admin::publish(&Options::parse(args, &["keys", "by"])?).await,
        _ => Err(USAGE.into()),
    }
}

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("control-api: {}", describe(&*e));
        std::process::exit(1);
    }
}

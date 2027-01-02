use std::{env, future::pending, path::PathBuf, process::ExitCode, sync::Arc};

use fugu::{
    Engines, Fugu,
    engine::Engine,
    log::Log,
    policy::{Policy, Profile},
    serve,
};
use hyper::{Uri, header::HeaderValue};
use tokio::{
    net::TcpListener,
    signal::unix::{SignalKind, signal},
};

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("fugu: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    let path = PathBuf::from(var("FUGU_POLICY").unwrap_or("/etc/fugu/policy.json".into()));
    let listen = var("FUGU_LISTEN").unwrap_or("0.0.0.0:8480".into());
    let mut key = HeaderValue::from_str(&required("FUGU_APPSEC_KEY")?)
        .map_err(|_| "FUGU_APPSEC_KEY has characters a header cannot hold")?;
    key.set_sensitive(true);

    let log = Arc::new(Log::new(std::io::stdout()));
    let engine = |profile, variable, value: String| {
        let uri: Uri = value.parse().map_err(|e| format!("{variable}: {e}"))?;
        if uri.scheme_str() != Some("http") {
            return Err(format!("{variable} must start with http://"));
        }
        Ok(Engine::new(profile, uri, key.clone(), log.clone()))
    };
    let engines = Engines {
        standard: engine(
            Profile::Standard,
            "FUGU_APPSEC_URL",
            required("FUGU_APPSEC_URL")?,
        )?,
        strict: var("FUGU_APPSEC_STRICT_URL")
            .map(|value| engine(Profile::Strict, "FUGU_APPSEC_STRICT_URL", value))
            .transpose()?
            .map(Arc::new),
    };
    let fugu = Arc::new(Fugu::new(Policy::load(&path)?, engines, log.clone())?);

    let on = |kind| signal(kind).map_err(|e| format!("signal: {e}"));
    let mut reload = on(SignalKind::hangup())?;
    let mut terminate = on(SignalKind::terminate())?;
    let mut interrupt = on(SignalKind::interrupt())?;

    let listener = TcpListener::bind(&listen)
        .await
        .map_err(|e| format!("listen on {listen}: {e}"))?;
    log.note("started", listen);

    let reloads = async {
        while reload.recv().await.is_some() {
            let result = Policy::load(&path).and_then(|policy| {
                let revision = policy.revision;
                fugu.apply(policy).map(|()| revision)
            });
            match result {
                Ok(revision) => log.note("policy_applied", format!("revision {revision}")),
                Err(e) => log.note("policy_refused", e),
            }
        }
        pending::<()>().await
    };
    let stop = async {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
    };
    tokio::select! {
        () = serve(listener, fugu.clone(), stop) => {}
        () = reloads => {}
    }
    Ok(())
}

fn var(name: &str) -> Option<String> {
    env::var(name).ok().filter(|value| !value.is_empty())
}

fn required(name: &str) -> Result<String, String> {
    var(name).ok_or(format!("{name} is not set"))
}

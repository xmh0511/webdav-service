use actix_web::{App, HttpServer, web};
use actix_web::{Error as ActixError, error::ErrorUnauthorized};
use actix_web::{dev::ServiceRequest, middleware};
use actix_web_httpauth::extractors::basic::BasicAuth;
use actix_web_httpauth::middleware::HttpAuthentication;
use clap::{Parser, Subcommand};
use dav_server::actix::*;
use dav_server::{DavConfig, DavHandler, localfs::LocalFs, memls::MemLs};
use env_logger::Env;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;

#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "windows")]
#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct ResetWebClient {
    #[arg(short, long)]
    reset: bool,
}

#[derive(Clone)]
struct AuthConfig {
    username: String,
    password: String,
}

#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    WebClient {},
    Start {
        #[arg(
            short,
            long,
            help = "Defaults to 127.0.0.1:4918; use 0.0.0.0 to expose all interfaces (HTTP is unencrypted)"
        )]
        addr: Option<SocketAddrV4>,
        #[arg(short, long, help = "Username; must be provided together with --pass")]
        user: Option<String>,
        #[arg(short, long, help = "Password; must be provided together with --user")]
        pass: Option<String>,
        #[arg(short, long)]
        dir: Option<String>,
        #[arg(short, long, default_value = "")]
        route: String,
    },
    BasicLevel {
        #[arg(long)]
        http: bool,
    },
}

// Basic Auth 验证函数
async fn do_auth(
    req: ServiceRequest,
    creds: BasicAuth,
) -> Result<ServiceRequest, (ActixError, ServiceRequest)> {
    let auth_config = req.app_data::<Option<AuthConfig>>().unwrap();
    if let Some(auth_config) = auth_config {
        if creds.user_id() == auth_config.username
            && creds.password() == Some(auth_config.password.as_str())
        {
            Ok(req)
        } else {
            log::debug!("Basic authentication failed for user {}", creds.user_id());
            Err((ErrorUnauthorized("unauthorized"), req))
        }
    } else {
        Ok(req)
    }
}

fn build_auth_config(
    username: Option<String>,
    password: Option<String>,
) -> io::Result<Option<AuthConfig>> {
    match (username, password) {
        (None, None) => Ok(None),
        (Some(username), Some(password)) if !username.trim().is_empty() && !password.is_empty() => {
            Ok(Some(AuthConfig { username, password }))
        }
        (Some(_), Some(_)) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "username and password must not be empty",
        )),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--user and --pass must be provided together",
        )),
    }
}

pub async fn dav_handler(req: DavRequest, dav_handler: web::Data<DavHandler>) -> DavResponse {
    if let Some(prefix) = req.prefix() {
        log::debug!("DAV request prefix: {}", prefix);
        let config = DavConfig::new().strip_prefix(prefix);
        dav_handler.handle_with(config, req.request).await.into()
    } else {
        dav_handler.handle(req.request).await.into()
    }
}

#[actix_web::main]
async fn main() -> io::Result<()> {
    env_logger::Builder::from_env(Env::default().default_filter_or("info")).init();
    let args = Args::parse();
    let (addr, user, pass, dir, route) = match args.command {
        Commands::WebClient {} => {
            #[cfg(target_os = "windows")]
            {
                windows::run_command("net stop WebClient")?;
                windows::run_command("net start WebClient")?;
                return Ok(());
            }
            #[cfg(not(target_os = "windows"))]
            {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "the webclient command is only supported on Windows",
                ));
            }
        }
        Commands::Start {
            addr,
            user,
            pass,
            dir,
            route,
        } => (addr, user, pass, dir, route),
        Commands::BasicLevel { http } => {
            #[cfg(target_os = "windows")]
            {
                windows::permit_http_auth(http)?;
                return Ok(());
            }
            #[cfg(not(target_os = "windows"))]
            {
                let _ = http;
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "the basic-level command is only supported on Windows",
                ));
            }
        }
    };
    log::debug!("DAV route prefix: {}", route);
    let addr = addr.unwrap_or(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 4918));
    let dir = if let Some(dir) = dir {
        let path = PathBuf::from(dir);
        if !path.is_dir() {
            panic!("dir must be a directory");
        }
        path
    } else {
        std::env::current_dir()?
    };
    let auth_config = build_auth_config(user, pass)?;
    let dav_server = DavHandler::builder()
        .strip_prefix(&route)
        .filesystem(LocalFs::new(dir.as_path(), false, false, false))
        .locksystem(MemLs::new())
        .build_handler();

    log::info!(
        "service on addr {} with the directory {}",
        addr,
        dir.as_path().to_string_lossy()
    );

    if auth_config.is_some() {
        HttpServer::new(move || {
            App::new()
                .wrap(middleware::Logger::default()) // 启用日志
                .app_data(auth_config.clone())
                .app_data(web::Data::new(dav_server.clone()))
                .wrap(HttpAuthentication::basic(do_auth))
                .service(web::resource("/{tail:.*}").to(dav_handler))
        })
        .bind(addr)?
        .run()
        .await
    } else {
        HttpServer::new(move || {
            App::new()
                .wrap(middleware::Logger::default()) // 启用日志
                .app_data(web::Data::new(dav_server.clone()))
                .service(web::resource("/{tail:.*}").to(dav_handler))
        })
        .bind(addr)?
        .run()
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::build_auth_config;

    #[test]
    fn no_credentials_disables_authentication() {
        assert!(build_auth_config(None, None).unwrap().is_none());
    }

    #[test]
    fn authentication_requires_both_nonempty_credentials() {
        assert!(build_auth_config(Some("user".into()), None).is_err());
        assert!(build_auth_config(None, Some("pass".into())).is_err());
        assert!(build_auth_config(Some("user".into()), Some(String::new())).is_err());
        assert!(
            build_auth_config(Some("user".into()), Some("pass".into()))
                .unwrap()
                .is_some()
        );
    }
}

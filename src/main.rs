use actix_web::{App, Either, HttpResponse, HttpServer, web};
use actix_web::{Error as ActixError, error::ErrorUnauthorized};
use actix_web::{dev::ServiceRequest, middleware};
use actix_web_httpauth::extractors::basic::BasicAuth;
use actix_web_httpauth::middleware::HttpAuthentication;
use clap::{Parser, Subcommand};
use dav_server::actix::*;
use dav_server::{DavHandler, DavMethodSet, davpath::DavPath, localfs::LocalFs};
use env_logger::Env;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;

mod locks;

#[cfg(target_os = "windows")]
mod windows;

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
    #[command(
        name = "restart-windows-webdav-client",
        about = "Restart the Windows WebClient service"
    )]
    RestartWindowsWebdavClient {},
    Start {
        #[arg(
            short,
            long = "listen",
            visible_alias = "addr",
            value_name = "IP:PORT",
            help = "Listen address (default: 127.0.0.1:4918; HTTP is unencrypted)"
        )]
        addr: Option<SocketAddr>,
        #[arg(
            short = 'u',
            long = "username",
            visible_alias = "user",
            help = "Enable Basic authentication; prompts for password if omitted"
        )]
        user: Option<String>,
        #[arg(
            short = 'p',
            long = "password",
            visible_alias = "pass",
            value_name = "PASSWORD",
            help = "Password (prefer interactive entry to avoid exposing it in process arguments)"
        )]
        pass: Option<String>,
        #[arg(
            short = 'd',
            long = "directory",
            visible_alias = "dir",
            value_name = "PATH",
            help = "Directory to share (default: current directory)"
        )]
        dir: Option<PathBuf>,
        #[arg(
            short = 'P',
            long = "path-prefix",
            value_name = "PREFIX",
            help = "URL path prefix, e.g. /dav",
            default_value = ""
        )]
        path_prefix: String,
        #[arg(long, help = "Reject WebDAV write operations")]
        read_only: bool,
    },
    #[command(
        name = "configure-windows-webdav-auth",
        about = "Configure Windows WebClient Basic authentication"
    )]
    ConfigureWindowsWebdavAuth {
        #[arg(
            long = "allow-http",
            help = "Allow Basic authentication over HTTP as well as HTTPS"
        )]
        allow_http: bool,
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
        (Some(username), Some(password))
            if !username.trim().is_empty() && !username.contains(':') && !password.is_empty() =>
        {
            Ok(Some(AuthConfig { username, password }))
        }
        (Some(_), Some(_)) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "username and password must not be empty, and username must not contain ':'",
        )),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--user and --pass must be provided together",
        )),
    }
}

fn valid_prefix(prefix: &str) -> bool {
    prefix.is_empty()
        || (prefix != "/"
            && !prefix.ends_with('/')
            && DavPath::new(prefix).is_ok_and(|path| path.as_bytes() == prefix.as_bytes()))
}

fn matches_prefix(path: &str, prefix: &str) -> bool {
    DavPath::new(path).is_ok_and(|path| {
        let path = path.as_bytes();
        let prefix = prefix.as_bytes();
        path == prefix
            || (path.starts_with(prefix)
                && (prefix.is_empty() || path.get(prefix.len()) == Some(&b'/')))
    })
}

async fn dav_handler(
    req: DavRequest,
    dav_handler: web::Data<DavHandler>,
    prefix: web::Data<String>,
) -> Either<DavResponse, HttpResponse> {
    if !(req.request.method() == "OPTIONS" && req.request.uri().path() == "*")
        && !matches_prefix(req.request.uri().path(), &prefix)
    {
        return Either::Right(HttpResponse::NotFound().finish());
    }
    if let Some(destination) = req.request.headers().get("destination") {
        let path = destination
            .to_str()
            .ok()
            .and_then(|value| value.parse::<actix_web::http::Uri>().ok());
        if !path.is_some_and(|uri| matches_prefix(uri.path(), &prefix)) {
            return Either::Right(HttpResponse::BadRequest().finish());
        }
    }
    Either::Left(dav_handler.handle(req.request).await.into())
}

#[actix_web::main]
async fn main() -> io::Result<()> {
    env_logger::Builder::from_env(Env::default().default_filter_or("info")).init();
    let args = Args::parse();
    let (addr, user, pass, dir, path_prefix, read_only) = match args.command {
        Commands::RestartWindowsWebdavClient {} => {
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
                    "the restart-windows-webdav-client command is only supported on Windows",
                ));
            }
        }
        Commands::Start {
            addr,
            user,
            pass,
            dir,
            path_prefix,
            read_only,
        } => (addr, user, pass, dir, path_prefix, read_only),
        Commands::ConfigureWindowsWebdavAuth { allow_http } => {
            #[cfg(target_os = "windows")]
            {
                windows::configure_webdav_auth(allow_http)?;
                return Ok(());
            }
            #[cfg(not(target_os = "windows"))]
            {
                let _ = allow_http;
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "the configure-windows-webdav-auth command is only supported on Windows",
                ));
            }
        }
    };
    let path_prefix = path_prefix.trim_end_matches('/').to_owned();
    if !valid_prefix(&path_prefix) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path prefix must be an absolute, normalized URL path without a trailing slash",
        ));
    }
    let addr = addr.unwrap_or(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4918));
    let dir = if let Some(dir) = dir {
        dir
    } else {
        std::env::current_dir()?
    };
    let dir = dir.canonicalize().map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("cannot access directory {}: {error}", dir.display()),
        )
    })?;
    if !dir.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("not a directory: {}", dir.display()),
        ));
    }
    let pass = match (&user, pass) {
        (Some(_), None) => Some(rpassword::prompt_password("Password: ")?),
        (_, pass) => pass,
    };
    let auth_config = build_auth_config(user, pass)?;
    let mut config = DavHandler::builder()
        .strip_prefix(&path_prefix)
        .filesystem(LocalFs::new(dir.as_path(), false, false, false))
        .locksystem(locks::ExpiringLocks::new());
    if read_only {
        config = config.methods(DavMethodSet::WEBDAV_RO);
    }
    let dav_server = config.build_handler();
    let prefix = web::Data::new(path_prefix);

    let anonymous = auth_config.is_none();
    let server = HttpServer::new(move || {
        App::new()
            .wrap(middleware::Logger::default())
            .app_data(auth_config.clone())
            .app_data(prefix.clone())
            .app_data(web::Data::new(dav_server.clone()))
            .wrap(middleware::Condition::new(
                !anonymous,
                HttpAuthentication::basic(do_auth),
            ))
            .service(web::resource("/{tail:.*}").to(dav_handler))
    })
    .bind(addr)?;
    log::info!(
        "{}service on {:?} with directory {}",
        if anonymous { "anonymous " } else { "" },
        server.addrs(),
        dir.display()
    );
    server.run().await
}

#[cfg(test)]
mod tests {
    use super::{Args, Commands, build_auth_config, dav_handler, matches_prefix, valid_prefix};
    use actix_web::{App, http::StatusCode, test as awtest, web};
    use clap::Parser;
    use dav_server::{DavHandler, DavMethodSet, memfs::MemFs};

    #[test]
    fn prefix_matches_path_segments_after_normalization() {
        assert!(matches_prefix("/dav/file", "/dav"));
        assert!(matches_prefix("/dav", "/dav"));
        assert!(!matches_prefix("/davfile", "/dav"));
        assert!(!matches_prefix("/dav/../file", "/dav"));
        assert!(!valid_prefix("dav"));
        assert!(!valid_prefix("/dav/"));
        assert!(valid_prefix("/dav"));
        assert!(valid_prefix(""));
    }

    #[test]
    fn path_prefix_command_line_options() {
        for option in ["--path-prefix", "-P"] {
            let args = Args::try_parse_from(["dav-service", "start", option, "/dav"]).unwrap();
            assert!(
                matches!(args.command, Commands::Start { path_prefix, .. } if path_prefix == "/dav")
            );
        }
        assert!(Args::try_parse_from(["dav-service", "start", "--route", "/dav"]).is_err());
    }

    #[test]
    fn no_credentials_disables_authentication() {
        assert!(build_auth_config(None, None).unwrap().is_none());
    }

    #[test]
    fn authentication_requires_both_nonempty_credentials() {
        assert!(build_auth_config(Some("user".into()), None).is_err());
        assert!(build_auth_config(None, Some("pass".into())).is_err());
        assert!(build_auth_config(Some("user".into()), Some(String::new())).is_err());
        assert!(build_auth_config(Some("user:name".into()), Some("pass".into())).is_err());
        assert!(
            build_auth_config(Some("user".into()), Some("pass".into()))
                .unwrap()
                .is_some()
        );
    }

    #[actix_web::test]
    async fn path_prefix_is_a_path_segment_for_source_and_destination() {
        let handler = DavHandler::builder()
            .strip_prefix("/dav")
            .filesystem(MemFs::new())
            .build_handler();
        let app = awtest::init_service(
            App::new()
                .app_data(web::Data::new("/dav".to_string()))
                .app_data(web::Data::new(handler))
                .service(web::resource("/{tail:.*}").to(dav_handler)),
        )
        .await;
        let put = awtest::TestRequest::put()
            .uri("/dav/ile.txt")
            .set_payload("contents")
            .to_request();
        assert!(awtest::call_service(&app, put).await.status().is_success());
        let get = awtest::TestRequest::get().uri("/davfile.txt").to_request();
        assert_eq!(
            awtest::call_service(&app, get).await.status(),
            StatusCode::NOT_FOUND
        );
        let copy = awtest::TestRequest::default()
            .method("COPY".parse().unwrap())
            .uri("/dav/ile.txt")
            .insert_header(("Destination", "http://localhost/davfile.txt"))
            .to_request();
        assert_eq!(
            awtest::call_service(&app, copy).await.status(),
            StatusCode::BAD_REQUEST
        );
    }

    #[actix_web::test]
    async fn read_only_mode_rejects_writes() {
        let handler = DavHandler::builder()
            .filesystem(MemFs::new())
            .methods(DavMethodSet::WEBDAV_RO)
            .build_handler();
        let app = awtest::init_service(
            App::new()
                .app_data(web::Data::new(String::new()))
                .app_data(web::Data::new(handler))
                .service(web::resource("/{tail:.*}").to(dav_handler)),
        )
        .await;
        let put = awtest::TestRequest::put()
            .uri("/file")
            .set_payload("data")
            .to_request();
        assert!(!awtest::call_service(&app, put).await.status().is_success());
    }
}

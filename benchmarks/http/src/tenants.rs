use super::{peer, Result};
use saml_rs::{EntityId, IdpDescriptor, MetadataTrustPolicy};
use std::{
    io::{self, Read},
    sync::Arc,
};

const ADDRESS: (&str, u16) = ("127.0.0.1", 14980);
const MOUNTS: [&str; 2] = ["/alpha", "/beta"];

fn base(path: &str) -> String {
    format!("http://localhost:14980{path}")
}

pub fn run(adapter: &str) -> Result {
    let mut xml = String::new();
    io::stdin().read_to_string(&mut xml)?;
    let idp = IdpDescriptor::from_metadata_xml(
        EntityId::try_new(peer::ISSUER)?,
        &xml,
        MetadataTrustPolicy::Unverified,
    )?;
    match adapter {
        "axum" => axum_server(idp),
        "actix-web" => actix_server(idp),
        "rocket" => rocket_server(idp),
        "warp" => warp_server(idp),
        _ => Err("unknown adapter".into()),
    }
}

#[tokio::main]
async fn axum_server(idp: IdpDescriptor) -> Result {
    use axum::{Extension, Router};
    use saml_rs_axum::{Saml, TenantRegistry, VerifiedLogin};
    let registry = TenantRegistry::new();
    let mut app = Router::new();
    for path in MOUNTS {
        let sp = Saml::builder(base(path), idp.clone())
            .allow_loopback_http()
            .credentials(peer::keys())
            .slo(saml_rs::LogoutBinding::Redirect)
            .in_memory()?;
        registry.insert(
            path,
            sp.routes(async |login: VerifiedLogin| login.redirect()),
        )?;
        app = app.route_service(
            &format!("{path}/login"),
            registry
                .routes()
                .layer(Extension(path))
                .into_service::<axum::body::Body>(),
        );
    }
    axum::serve(tokio::net::TcpListener::bind(ADDRESS).await?, app).await?;
    Ok(())
}

#[actix_web::main]
async fn actix_server(idp: IdpDescriptor) -> Result {
    use actix_web::{web, App, HttpServer};
    use saml_rs_actix_web::{Sp, Tenant, TenantRegistry};
    let registry = TenantRegistry::default();
    for path in MOUNTS {
        registry.insert(
            path,
            Arc::new(Sp::new(base(path).parse()?, idp.clone(), peer::keys())?),
        )?;
    }
    HttpServer::new(move || {
        App::new()
            .app_data(web::Data::new(registry.resolver()))
            .route(
                "/{team}/login",
                web::get().to(async |Tenant(sp): Tenant<Sp>, req| Sp::login(sp, req).await),
            )
    })
    .workers(3)
    .bind(ADDRESS)?
    .run()
    .await?;
    Ok(())
}

#[tokio::main]
async fn rocket_server(idp: IdpDescriptor) -> Result {
    use saml_rs_rocket::{Sp, TenantRegistry};
    let registry = TenantRegistry::default();
    let mut app = rocket::custom(rocket::Config {
        port: ADDRESS.1,
        workers: 3,
        log_level: rocket::config::LogLevel::Off,
        ..rocket::Config::debug_default()
    });
    for path in MOUNTS {
        registry.insert(
            path,
            Arc::new(Sp::new(&base(path), idp.clone(), peer::keys())?),
        )?;
        app = app.mount(path, Sp::tenant_routes());
    }
    app.manage(registry.resolver()).launch().await?;
    Ok(())
}

#[tokio::main]
async fn warp_server(idp: IdpDescriptor) -> Result {
    use hyper::{server::conn::http1, service::service_fn};
    use hyper_util::rt::TokioIo;
    use saml_rs_warp::{tenant_routes, Sp, TenantRegistry};
    use warp::Filter;
    let registry = TenantRegistry::default();
    for path in MOUNTS {
        let sp = Arc::new(Sp::new(base(path).parse()?, idp.clone(), peer::keys())?);
        let routes = warp::path::param::<String>()
            .and(sp.login())
            .map(|_, response| response)
            .boxed();
        registry.insert(path, Arc::new(routes))?;
    }
    let listener = tokio::net::TcpListener::bind(ADDRESS).await?;
    loop {
        let (stream, _) = listener.accept().await?;
        let resolver = registry.resolver();
        tokio::spawn(async move {
            let service = service_fn(|req| async {
                Ok::<_, std::convert::Infallible>(tenant_routes(&resolver, req).await)
            });
            let _ = http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}

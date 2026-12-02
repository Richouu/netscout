//! Examen d'un hôte vivant : noms et services, après la détection de présence.

use std::future::Future;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Semaphore;

use crate::iface::NetInterface;
use crate::names::{NameLookup, NameResolver};
use crate::osdetect::{self, OsGuess};
use crate::services;
use crate::web;

#[derive(Clone, Debug)]
pub struct InspectContext {
    pub timeout: Duration,
    pub resolve_names: bool,
    /// Devine le système : ouvre de vraies connexions SSH, SMB, RDP et web vers l'hôte.
    pub detect_os: bool,
    /// Lit le titre de la page des appareils web (une requête GET, sans identifiant).
    pub web_titles: bool,
    pub service_ports: Arc<[u16]>,
    /// Même limite de connexions que les sondes de présence.
    pub sockets: Arc<Semaphore>,
}

impl InspectContext {
    pub fn is_enabled(&self) -> bool {
        self.resolve_names || self.detect_os || !self.service_ports.is_empty()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Inspection {
    pub names: NameLookup,
    pub open_ports: Vec<u16>,
    pub os: Option<OsGuess>,
    pub web_title: Option<String>,
}

/// Examen d'un hôte, remplaçable dans les tests.
pub trait Inspector: Send + Sync + 'static {
    fn inspect(
        &self,
        ip: Ipv4Addr,
        ctx: &InspectContext,
    ) -> impl Future<Output = Inspection> + Send;
}

pub struct SystemInspector {
    names: NameResolver,
}

impl SystemInspector {
    /// Doit être appelé depuis un runtime tokio.
    pub fn new(interfaces: &[NetInterface]) -> Self {
        Self {
            names: NameResolver::new(interfaces),
        }
    }
}

impl Inspector for SystemInspector {
    async fn inspect(&self, ip: Ipv4Addr, ctx: &InspectContext) -> Inspection {
        let names = async {
            if ctx.resolve_names {
                self.names.resolve(ip, ctx.timeout).await
            } else {
                NameLookup::default()
            }
        };
        let ports = services::open_ports(ip, &ctx.service_ports, ctx.timeout, &ctx.sockets);
        let (names, open_ports) = tokio::join!(names, ports);
        let os = async {
            if ctx.detect_os {
                osdetect::detect(ip, &names.names, &open_ports, ctx).await
            } else {
                None
            }
        };
        let web_title = async {
            if ctx.web_titles {
                web::title(ip, &open_ports).await
            } else {
                None
            }
        };
        let (os, web_title) = tokio::join!(os, web_title);
        Inspection {
            names,
            open_ports,
            os,
            web_title,
        }
    }
}

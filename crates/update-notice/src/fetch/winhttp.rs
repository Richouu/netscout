//! Requête par WinHTTP, fourni par Windows : ses certificats et ses réglages de proxy.

#![allow(unsafe_code)]

use std::ffi::c_void;
use std::ptr::{null, null_mut};
use std::sync::mpsc;
use std::time::Instant;

use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Networking::WinHttp::{
    ERROR_WINHTTP_CANNOT_CONNECT, ERROR_WINHTTP_HEADER_NOT_FOUND, ERROR_WINHTTP_NAME_NOT_RESOLVED,
    WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_DISABLE_AUTHENTICATION, WINHTTP_DISABLE_COOKIES,
    WINHTTP_DISABLE_REDIRECTS, WINHTTP_FLAG_SECURE, WINHTTP_OPTION_DISABLE_FEATURE,
    WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_QUERY_LOCATION, WINHTTP_QUERY_STATUS_CODE,
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryHeaders,
    WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest, WinHttpSetOption,
    WinHttpSetTimeouts,
};

use super::{Answer, CONNECT_TIMEOUT, Target, long_redirect, remaining, too_large};
use crate::Error;

/// Adresse de redirection la plus longue acceptée, en caractères.
const MAX_LOCATION: usize = 8192;

struct Handle(*mut c_void);

impl Handle {
    fn new(raw: *mut c_void) -> Result<Self, Error> {
        if raw.is_null() {
            Err(last_error())
        } else {
            Ok(Self(raw))
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY : la poignée vient de WinHTTP et n'est fermée qu'ici.
        unsafe { WinHttpCloseHandle(self.0) };
    }
}

fn last_error() -> Error {
    // SAFETY : lit le code d'erreur du thread, sans argument.
    match unsafe { GetLastError() } {
        ERROR_WINHTTP_NAME_NOT_RESOLVED | ERROR_WINHTTP_CANNOT_CONNECT => Error::Unreachable,
        code => Error::Fetch(format!("WinHTTP {code}")),
    }
}

fn done(result: i32) -> Result<(), Error> {
    if result == 0 {
        Err(last_error())
    } else {
        Ok(())
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// Dans un thread à part : les délais de WinHTTP valent par étape et ne bornent pas l'ensemble.
/// Passé l'échéance, la requête est abandonnée et le thread finit seul.
pub(super) fn get(
    target: &Target,
    agent: &str,
    limit: usize,
    deadline: Instant,
) -> Result<Answer, Error> {
    let (sender, receiver) = mpsc::channel();
    let (target, agent) = (target.clone(), agent.to_owned());
    std::thread::spawn(move || {
        let _ = sender.send(request(&target, &agent, limit, deadline));
    });
    receiver
        .recv_timeout(remaining(deadline)?)
        .map_err(|_| Error::Fetch("délai dépassé".to_owned()))?
}

fn request(target: &Target, agent: &str, limit: usize, deadline: Instant) -> Result<Answer, Error> {
    let (agent, host) = (wide(agent), wide(&target.host));
    let (verb, path) = (wide("GET"), wide(&target.path));
    // SAFETY : chaque chaîne est terminée par zéro et vit jusqu'à la fin de la fonction ; les
    // poignées sont vérifiées par Handle, et fermées dans l'ordre inverse de leur ouverture.
    let session = Handle::new(unsafe {
        WinHttpOpen(
            agent.as_ptr(),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            null(),
            null(),
            0,
        )
    })?;
    // Nom, connexion, envoi et réponse : quatre attentes qui tiennent ensemble dans l'échéance.
    set_timeouts(&session, deadline, 4)?;
    // SAFETY : session ouverte, nom d'hôte terminé par zéro.
    let connection =
        Handle::new(unsafe { WinHttpConnect(session.0, host.as_ptr(), target.port, 0) })?;
    // SAFETY : connexion ouverte, chaînes terminées par zéro ; les pointeurs nuls demandent les
    // valeurs par défaut.
    let request = Handle::new(unsafe {
        WinHttpOpenRequest(
            connection.0,
            verb.as_ptr(),
            path.as_ptr(),
            null(),
            null(),
            null(),
            if target.secure {
                WINHTTP_FLAG_SECURE
            } else {
                0
            },
        )
    })?;
    let disabled: u32 =
        WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION;
    // SAFETY : l'option attend un u32, dont la taille est donnée.
    done(unsafe {
        WinHttpSetOption(
            request.0,
            WINHTTP_OPTION_DISABLE_FEATURE,
            (&raw const disabled).cast(),
            size_of::<u32>() as u32,
        )
    })?;
    // SAFETY : requête ouverte, sans en-tête ni contenu supplémentaire.
    done(unsafe { WinHttpSendRequest(request.0, null(), 0, null(), 0, 0, 0) })?;
    // SAFETY : requête envoyée ci-dessus.
    done(unsafe { WinHttpReceiveResponse(request.0, null_mut()) })?;

    let mut body = Vec::new();
    let mut chunk = [0_u8; 1024];
    loop {
        set_timeouts(&request, deadline, 1)?;
        let mut read = 0_u32;
        // SAFETY : le tampon et sa taille vont ensemble ; read reçoit le nombre d'octets écrits.
        done(unsafe {
            WinHttpReadData(
                request.0,
                chunk.as_mut_ptr().cast(),
                chunk.len() as u32,
                &raw mut read,
            )
        })?;
        if read == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..read as usize]);
        if body.len() > limit {
            return Err(too_large());
        }
    }
    Ok(Answer {
        status: status(&request)?,
        location: location(&request)?,
        body,
    })
}

/// Partage le temps restant entre `steps` attentes ; une erreur s'il est écoulé.
fn set_timeouts(handle: &Handle, deadline: Instant, steps: u32) -> Result<(), Error> {
    let step = CONNECT_TIMEOUT.min(remaining(deadline)? / steps);
    // Zéro voudrait dire sans limite.
    let step = i32::try_from(step.as_millis()).unwrap_or(i32::MAX).max(1);
    // SAFETY : poignée de session ou de requête ouverte, durées en millisecondes.
    done(unsafe { WinHttpSetTimeouts(handle.0, step, step, step, step) })
}

fn status(request: &Handle) -> Result<u16, Error> {
    let mut status = 0_u32;
    let mut size = size_of::<u32>() as u32;
    // SAFETY : WINHTTP_QUERY_FLAG_NUMBER écrit un u32, dont la taille est donnée.
    done(unsafe {
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            (&raw mut status).cast(),
            &raw mut size,
            null_mut(),
        )
    })?;
    u16::try_from(status).map_err(|_| Error::Fetch("code HTTP invalide".to_owned()))
}

/// En-tête `Location` ; `None` s'il est absent.
fn location(request: &Handle) -> Result<Option<String>, Error> {
    let mut buffer = vec![0_u16; MAX_LOCATION];
    let mut size = (buffer.len() * size_of::<u16>()) as u32;
    // SAFETY : le tampon et sa taille en octets vont ensemble ; size reçoit la taille écrite.
    let found = unsafe {
        WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_LOCATION,
            null(),
            buffer.as_mut_ptr().cast(),
            &raw mut size,
            null_mut(),
        )
    };
    if found == 0 {
        // SAFETY : lit le code d'erreur du thread, sans argument.
        return match unsafe { GetLastError() } {
            ERROR_WINHTTP_HEADER_NOT_FOUND => Ok(None),
            _ => Err(long_redirect()),
        };
    }
    let text = buffer
        .get(..size as usize / size_of::<u16>())
        .unwrap_or_default();
    Ok(Some(String::from_utf16_lossy(text)))
}

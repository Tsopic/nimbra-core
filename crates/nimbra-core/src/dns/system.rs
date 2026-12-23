//! The system's own DNS on Windows, which has no `/etc/resolv.conf`: `DnsQuery_W` asks the
//! resolvers Windows is set up with (its cache, VPN rules and encrypted DNS included), as
//! any app on it looking up a name would.
//!
//! Security notes:
//! - Only the name goes to Windows, and Windows sends it only to the resolvers it uses.
//! - Only records of the type asked for, from the answer section, are read, at most
//!   `MOST_RECORDS` of them; each string is read up to its terminating zero and at most
//!   `MOST_UNITS` UTF-16 units, and one that is longer or not valid UTF-16 is dropped.
//! - The record list Windows gives is freed on every path (`Records`).
//! - The answers then go through the same checks as an app resolver's (`dns::from_app`,
//!   `dns::services`): valid host names only, a few at most.

use std::ffi::c_void;
use std::ptr::null_mut;

use anyhow::{Result, bail};
use windows_sys::Win32::Foundation::{DNS_ERROR_RCODE_NAME_ERROR, DNS_INFO_NO_RECORDS};
use windows_sys::Win32::NetworkManagement::Dns::{
    DNS_QUERY_STANDARD, DNS_RECORDA, DNS_RECORDW, DNS_TYPE_MX, DNS_TYPE_SRV, DNS_TYPE_TEXT,
    DNSREC_ANSWER, DnsFree, DnsFreeRecordList, DnsQuery_W,
};
use windows_sys::core::PWSTR;

/// The most records read from one answer.
const MOST_RECORDS: usize = 64;
/// The longest string read from a record, in UTF-16 units: a host name is at most 255
/// characters, and so is each string of a TXT record.
const MOST_UNITS: usize = 1024;

/// Answers the engine's lookups through `DnsQuery_W`.
pub(super) struct System;

impl super::Resolver for System {
    fn mx(&self, domain: &str) -> Result<Vec<(u16, String)>> {
        query(domain, DNS_TYPE_MX, |record| {
            // SAFETY: `query` hands only live MX records, whose data is `DNS_MX_DATAW`.
            let mx = unsafe { (*record).Data.MX };
            Some((mx.wPreference, text(mx.pNameExchange)?))
        })
    }

    fn txt(&self, domain: &str) -> Result<Vec<String>> {
        query(domain, DNS_TYPE_TEXT, |record| {
            // SAFETY: `query` hands only live TXT records, whose data is `DNS_TXT_DATAW`:
            // `dwStringCount` strings in the array that starts at `pStringArray` and runs
            // past the struct, so it is read through the record's pointer, never a copy.
            let (count, strings) = unsafe {
                let data = &raw const (*record).Data.TXT;
                (
                    (*data).dwStringCount as usize,
                    (&raw const (*data).pStringArray).cast::<PWSTR>(),
                )
            };
            let mut joined = String::new();
            for i in 0..count.min(MOST_RECORDS) {
                // SAFETY: `i` is below the count Windows gave for this array.
                joined.push_str(&text(unsafe { *strings.add(i) })?);
            }
            Some(joined)
        })
    }

    fn srv(&self, name: &str) -> Result<Vec<(u16, u16, u16, String)>> {
        query(name, DNS_TYPE_SRV, |record| {
            // SAFETY: `query` hands only live SRV records, whose data is `DNS_SRV_DATAW`.
            let srv = unsafe { (*record).Data.SRV };
            Some((
                srv.wPriority,
                srv.wWeight,
                srv.wPort,
                text(srv.pNameTarget)?,
            ))
        })
    }
}

/// The record list `DnsQuery_W` gives, freed when dropped.
struct Records(*mut DNS_RECORDW);

impl Drop for Records {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the list came from `DnsQuery_W` and is freed once, here.
            unsafe { DnsFree(self.0.cast::<c_void>().cast_const(), DnsFreeRecordList) };
        }
    }
}

/// Asks Windows for `name`'s records of `kind`, and reads each of the answer's records of
/// that kind with `read`. Empty when the name or its records do not exist. Blocking
/// (network), for as long as Windows' own resolver waits.
fn query<T>(
    name: &str,
    kind: u16,
    read: impl Fn(*const DNS_RECORDW) -> Option<T>,
) -> Result<Vec<T>> {
    if name.is_empty() || name.contains('\0') {
        bail!("not a domain name");
    }
    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let mut list: *mut DNS_RECORDW = null_mut();
    // SAFETY: `wide` ends in a zero and outlives the call; `list` receives the records
    // (the bindings type the pointer as the ANSI record, but `DnsQuery_W` fills in
    // `DNS_RECORDW`s), and is freed by `Records`.
    let status = unsafe {
        DnsQuery_W(
            wide.as_ptr(),
            kind,
            DNS_QUERY_STANDARD,
            null_mut(),
            (&raw mut list).cast::<*mut DNS_RECORDA>(),
            null_mut(),
        )
    };
    let records = Records(list);
    match status {
        0 => {}
        DNS_ERROR_RCODE_NAME_ERROR => return Ok(Vec::new()),
        status if status as i32 == DNS_INFO_NO_RECORDS => return Ok(Vec::new()),
        status => bail!("the system's DNS resolver did not answer (error {status})"),
    }
    let mut found = Vec::new();
    let mut record: *const DNS_RECORDW = records.0;
    for _ in 0..MOST_RECORDS {
        if record.is_null() {
            break;
        }
        // SAFETY: `record` is a live entry of the list `records` holds.
        let (of_kind, section, next) =
            unsafe { ((*record).wType, (*record).Flags.DW & 0b11, (*record).pNext) };
        if of_kind == kind && section == DNSREC_ANSWER {
            found.extend(read(record));
        }
        record = next.cast_const();
    }
    Ok(found)
}

/// The zero-terminated UTF-16 string at `at`, or `None` when it is missing, longer than
/// `MOST_UNITS` or not valid UTF-16.
fn text(at: PWSTR) -> Option<String> {
    if at.is_null() {
        return None;
    }
    let mut units = Vec::new();
    for i in 0..=MOST_UNITS {
        // SAFETY: Windows' strings end in a zero, and reading stops at the first one.
        let unit = unsafe { *at.add(i) };
        if unit == 0 {
            return String::from_utf16(&units).ok();
        }
        units.push(unit);
    }
    None
}

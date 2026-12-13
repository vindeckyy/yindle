//! `cups-dbus` — `org.cups.cupsd.Notifier` D-Bus signal publisher.
//!
//! Emits standard CUPS D-Bus signals (`/org/cups/cupsd/Notifier` on interface
//! `org.cups.cupsd.Notifier`) directly over the D-Bus Unix domain socket wire
//! protocol v1 with zero external runtime dependencies.
//!
//! When the system D-Bus socket (`/run/dbus/system_bus_socket`) is absent or
//! unreachable (for example inside minimal containers), [`Notifier::connect_system`]
//! gracefully degrades to a no-op publisher so `cupsd` never fails to boot.

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::net::UnixStream;

/// Default Linux system D-Bus Unix socket path.
pub const SYSTEM_BUS_SOCKET: &str = "/run/dbus/system_bus_socket";
/// CUPS D-Bus notifier object path.
pub const OBJECT_PATH: &str = "/org/cups/cupsd/Notifier";
/// CUPS D-Bus notifier interface name.
pub const INTERFACE: &str = "org.cups.cupsd.Notifier";
/// Maximum allowed byte length of a single D-Bus SASL handshake line (`BUG-94`).
pub const MAX_SASL_LINE_BYTES: usize = 1024;
/// Default bounded outbound signal queue capacity for [`Notifier`] (`BUG-94`).
pub const DEFAULT_QUEUE_CAPACITY: usize = 256;
/// Default minimum delay between automatic D-Bus reconnect attempts (`BUG-94`).
pub const DEFAULT_RECONNECT_BACKOFF: Duration = Duration::from_secs(5);

const DBUS_PATH: &str = "/org/freedesktop/DBus";
const DBUS_IFACE: &str = "org.freedesktop.DBus";
const PEER_IFACE: &str = "org.freedesktop.DBus.Peer";
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const DRAIN_INTERVAL: Duration = Duration::from_millis(50);
const MAX_SASL_ROUNDS: usize = 4;
const MAX_INBOUND_DRAIN_PER_TICK: usize = 64 * 1024;
const MAX_INBOUND_BUF_BYTES: usize = 1024 * 1024 + 64 * 1024 + 32;

/// Server lifecycle signals on `org.cups.cupsd.Notifier` (signature `"s"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerEventKind {
    /// `ServerStarted`
    Started,
    /// `ServerStopped`
    Stopped,
    /// `ServerRestarted`
    Restarted,
    /// `ServerAudit`
    Audit,
}

impl ServerEventKind {
    /// D-Bus signal member name.
    #[must_use]
    pub const fn member(self) -> &'static str {
        match self {
            Self::Started => "ServerStarted",
            Self::Stopped => "ServerStopped",
            Self::Restarted => "ServerRestarted",
            Self::Audit => "ServerAudit",
        }
    }
}

/// Printer lifecycle/state signals on `org.cups.cupsd.Notifier` (signature `"sssusb"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrinterEventKind {
    /// `PrinterAdded`
    Added,
    /// `PrinterDeleted`
    Deleted,
    /// `PrinterModified`
    Modified,
    /// `PrinterRestarted`
    Restarted,
    /// `PrinterShutdown`
    Shutdown,
    /// `PrinterStopped`
    Stopped,
    /// `PrinterStateChanged`
    StateChanged,
}

impl PrinterEventKind {
    /// D-Bus signal member name.
    #[must_use]
    pub const fn member(self) -> &'static str {
        match self {
            Self::Added => "PrinterAdded",
            Self::Deleted => "PrinterDeleted",
            Self::Modified => "PrinterModified",
            Self::Restarted => "PrinterRestarted",
            Self::Shutdown => "PrinterShutdown",
            Self::Stopped => "PrinterStopped",
            Self::StateChanged => "PrinterStateChanged",
        }
    }
}

/// Job lifecycle/state signals on `org.cups.cupsd.Notifier` (signature `"sssusbuussu"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobEventKind {
    /// `JobCreated`
    Created,
    /// `JobCompleted`
    Completed,
    /// `JobState`
    State,
    /// `JobConfigChanged`
    ConfigChanged,
    /// `JobProgress`
    Progress,
}

impl JobEventKind {
    /// D-Bus signal member name.
    #[must_use]
    pub const fn member(self) -> &'static str {
        match self {
            Self::Created => "JobCreated",
            Self::Completed => "JobCompleted",
            Self::State => "JobState",
            Self::ConfigChanged => "JobConfigChanged",
            Self::Progress => "JobProgress",
        }
    }
}

/// Payload for printer D-Bus signals (matches upstream `notifier/dbus.c` `"sssusb"`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrinterSignalPayload {
    /// Human-readable notification text.
    pub text: String,
    /// Printer URI (e.g. `ipp://localhost/printers/office`).
    pub printer_uri: String,
    /// Printer queue name.
    pub printer_name: String,
    /// IPP `printer-state` enum (3 = idle, 4 = processing, 5 = stopped).
    pub printer_state: u32,
    /// Comma-separated `printer-state-reasons`.
    pub printer_state_reasons: String,
    /// Whether the printer is accepting jobs.
    pub printer_is_accepting_jobs: bool,
}

/// Payload for job D-Bus signals (matches upstream `notifier/dbus.c` `"sssusbuussu"`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct JobSignalPayload {
    /// Printer context fields shared with printer signals.
    pub printer: PrinterSignalPayload,
    /// IPP `job-id`.
    pub job_id: u32,
    /// IPP `job-state` enum.
    pub job_state: u32,
    /// Comma-separated `job-state-reasons`.
    pub job_state_reasons: String,
    /// Job title (`job-name`).
    pub job_name: String,
    /// `job-impressions-completed`.
    pub job_impressions_completed: u32,
}

/// A CUPS D-Bus signal ready for marshaling or emission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CupsSignal {
    /// Server-level signal (`"s"`).
    Server {
        /// Specific server signal kind.
        kind: ServerEventKind,
        /// Human-readable message text.
        text: String,
    },
    /// Printer-level signal (`"sssusb"`).
    Printer {
        /// Specific printer signal kind.
        kind: PrinterEventKind,
        /// Printer fields.
        payload: PrinterSignalPayload,
    },
    /// Job-level signal (`"sssusbuussu"`).
    Job {
        /// Specific job signal kind.
        kind: JobEventKind,
        /// Job + printer fields.
        payload: JobSignalPayload,
    },
}

impl CupsSignal {
    /// D-Bus signal member name.
    #[must_use]
    pub const fn member(&self) -> &'static str {
        match self {
            Self::Server { kind, .. } => kind.member(),
            Self::Printer { kind, .. } => kind.member(),
            Self::Job { kind, .. } => kind.member(),
        }
    }

    /// D-Bus body type signature.
    #[must_use]
    pub const fn signature(&self) -> &'static str {
        match self {
            Self::Server { .. } => "s",
            Self::Printer { .. } => "sssusb",
            Self::Job { .. } => "sssusbuussu",
        }
    }

    /// Marshal this signal into a complete D-Bus v1 wire message.
    #[must_use]
    pub fn marshal(&self, serial: u32) -> Vec<u8> {
        let mut body = wire::BodyWriter::new();
        match self {
            Self::Server { text, .. } => {
                body.write_string(text);
            }
            Self::Printer { payload, .. } => {
                write_printer_payload(&mut body, payload);
            }
            Self::Job { payload, .. } => {
                write_printer_payload(&mut body, &payload.printer);
                body.write_u32(payload.job_id);
                body.write_u32(payload.job_state);
                body.write_string(&payload.job_state_reasons);
                body.write_string(&payload.job_name);
                body.write_u32(payload.job_impressions_completed);
            }
        }
        wire::marshal_signal(
            OBJECT_PATH,
            INTERFACE,
            self.member(),
            self.signature(),
            &body.into_bytes(),
            serial,
        )
    }
}

fn write_printer_payload(w: &mut wire::BodyWriter, p: &PrinterSignalPayload) {
    w.write_string(&p.text);
    w.write_string(&p.printer_uri);
    w.write_string(&p.printer_name);
    w.write_u32(p.printer_state);
    w.write_string(&p.printer_state_reasons);
    w.write_bool(p.printer_is_accepting_jobs);
}

/// D-Bus wire protocol v1 marshaling and unmarshaling helpers.
pub mod wire {
    use std::io;

    /// D-Bus message types (spec §Message Format).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    #[repr(u8)]
    pub enum MessageType {
        /// `METHOD_CALL` (1)
        MethodCall = 1,
        /// `METHOD_RETURN` (2)
        MethodReturn = 2,
        /// `ERROR` (3)
        Error = 3,
        /// `SIGNAL` (4)
        Signal = 4,
    }

    impl MessageType {
        /// Convert from wire byte.
        #[must_use]
        pub const fn from_byte(b: u8) -> Option<Self> {
            match b {
                1 => Some(Self::MethodCall),
                2 => Some(Self::MethodReturn),
                3 => Some(Self::Error),
                4 => Some(Self::Signal),
                _ => None,
            }
        }
    }

    /// Header flag: sender does not expect a reply.
    pub const FLAG_NO_REPLY_EXPECTED: u8 = 0x01;

    /// Header field codes.
    pub const FIELD_PATH: u8 = 1;
    /// Interface name field code.
    pub const FIELD_INTERFACE: u8 = 2;
    /// Member name field code.
    pub const FIELD_MEMBER: u8 = 3;
    /// Error name field code.
    pub const FIELD_ERROR_NAME: u8 = 4;
    /// Reply serial field code.
    pub const FIELD_REPLY_SERIAL: u8 = 5;
    /// Destination field code.
    pub const FIELD_DESTINATION: u8 = 6;
    /// Sender field code.
    pub const FIELD_SENDER: u8 = 7;
    /// Body signature field code.
    pub const FIELD_SIGNATURE: u8 = 8;

    /// Little-endian D-Bus body serializer.
    #[derive(Debug, Default)]
    pub struct BodyWriter {
        buf: Vec<u8>,
    }

    impl BodyWriter {
        /// Create an empty writer.
        #[must_use]
        pub fn new() -> Self {
            Self { buf: Vec::new() }
        }

        /// Pad buffer with zero bytes to `align` (power of 2).
        pub fn align(&mut self, align: usize) {
            let rem = self.buf.len() % align;
            if rem != 0 {
                self.buf.resize(self.buf.len() + (align - rem), 0);
            }
        }

        /// Write a `BYTE` (`y`).
        pub fn write_byte(&mut self, v: u8) {
            self.buf.push(v);
        }

        /// Write a `UINT32` (`u`) aligned to 4 bytes.
        pub fn write_u32(&mut self, v: u32) {
            self.align(4);
            self.buf.extend_from_slice(&v.to_le_bytes());
        }

        /// Write a `BOOLEAN` (`b`) encoded as `0u32` or `1u32`.
        pub fn write_bool(&mut self, v: bool) {
            self.write_u32(u32::from(v));
        }

        /// Write a `STRING` (`s`) or `OBJECT_PATH` (`o`), stripping any interior NULs.
        pub fn write_string(&mut self, s: &str) {
            let clean: std::borrow::Cow<'_, str> = if s.contains('\0') {
                std::borrow::Cow::Owned(s.replace('\0', ""))
            } else {
                std::borrow::Cow::Borrowed(s)
            };
            let bytes = clean.as_bytes();
            let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
            self.write_u32(len);
            self.buf.extend_from_slice(&bytes[..len as usize]);
            self.buf.push(0);
        }

        /// Write a `SIGNATURE` (`g`) (`u8` length + ASCII + NUL).
        pub fn write_signature(&mut self, sig: &str) {
            let bytes = sig.as_bytes();
            let len = u8::try_from(bytes.len()).unwrap_or(u8::MAX);
            self.buf.push(len);
            self.buf.extend_from_slice(&bytes[..usize::from(len)]);
            self.buf.push(0);
        }

        /// Consume and return the marshaled bytes.
        #[must_use]
        pub fn into_bytes(self) -> Vec<u8> {
            self.buf
        }
    }

    fn push_header_field_str(fields: &mut BodyWriter, code: u8, variant_sig: &str, value: &str) {
        fields.align(8);
        fields.write_byte(code);
        fields.write_signature(variant_sig);
        if variant_sig == "g" {
            fields.write_signature(value);
        } else {
            fields.write_string(value);
        }
    }

    fn finish_message(
        msg_type: MessageType,
        flags: u8,
        serial: u32,
        fields_bytes: &[u8],
        body: &[u8],
    ) -> Vec<u8> {
        let body_len = u32::try_from(body.len()).unwrap_or(u32::MAX);
        let fields_len = u32::try_from(fields_bytes.len()).unwrap_or(u32::MAX);
        let serial = if serial == 0 { 1 } else { serial };

        let mut out = Vec::with_capacity(16 + fields_bytes.len() + 8 + body.len());
        out.push(b'l'); // little-endian
        out.push(msg_type as u8);
        out.push(flags);
        out.push(1); // D-Bus protocol version 1
        out.extend_from_slice(&body_len.to_le_bytes());
        out.extend_from_slice(&serial.to_le_bytes());
        out.extend_from_slice(&fields_len.to_le_bytes());
        out.extend_from_slice(fields_bytes);
        // Header must be padded to an 8-byte boundary before the body.
        let rem = out.len() % 8;
        if rem != 0 {
            out.resize(out.len() + (8 - rem), 0);
        }
        out.extend_from_slice(body);
        out
    }

    /// Marshal a D-Bus `SIGNAL` message.
    #[must_use]
    pub fn marshal_signal(
        path: &str,
        interface: &str,
        member: &str,
        signature: &str,
        body: &[u8],
        serial: u32,
    ) -> Vec<u8> {
        let mut fields = BodyWriter::new();
        push_header_field_str(&mut fields, FIELD_PATH, "o", path);
        push_header_field_str(&mut fields, FIELD_INTERFACE, "s", interface);
        push_header_field_str(&mut fields, FIELD_MEMBER, "s", member);
        if !signature.is_empty() {
            push_header_field_str(&mut fields, FIELD_SIGNATURE, "g", signature);
        }
        finish_message(
            MessageType::Signal,
            FLAG_NO_REPLY_EXPECTED,
            serial,
            &fields.into_bytes(),
            body,
        )
    }

    /// Marshal an `org.freedesktop.DBus.Hello` `METHOD_CALL` message.
    #[must_use]
    pub fn marshal_hello(serial: u32) -> Vec<u8> {
        let mut fields = BodyWriter::new();
        push_header_field_str(&mut fields, FIELD_PATH, "o", super::DBUS_PATH);
        push_header_field_str(&mut fields, FIELD_INTERFACE, "s", super::DBUS_IFACE);
        push_header_field_str(&mut fields, FIELD_MEMBER, "s", "Hello");
        push_header_field_str(&mut fields, FIELD_DESTINATION, "s", super::DBUS_IFACE);
        finish_message(
            MessageType::MethodCall,
            0,
            serial,
            &fields.into_bytes(),
            &[],
        )
    }

    /// Marshal an empty `METHOD_RETURN` message (e.g. reply to `Peer.Ping`).
    #[must_use]
    pub fn marshal_method_return_empty(
        reply_serial: u32,
        serial: u32,
        destination: Option<&str>,
    ) -> Vec<u8> {
        let mut fields = BodyWriter::new();
        fields.align(8);
        fields.write_byte(FIELD_REPLY_SERIAL);
        fields.write_signature("u");
        fields.write_u32(reply_serial);
        if let Some(dest) = destination {
            push_header_field_str(&mut fields, FIELD_DESTINATION, "s", dest);
        }
        finish_message(
            MessageType::MethodReturn,
            0,
            serial,
            &fields.into_bytes(),
            &[],
        )
    }

    /// Marshal a `METHOD_RETURN` message carrying a single string (used for replies/tests).
    #[must_use]
    pub fn marshal_method_return_string(reply_serial: u32, serial: u32, value: &str) -> Vec<u8> {
        let mut fields = BodyWriter::new();
        fields.align(8);
        fields.write_byte(FIELD_REPLY_SERIAL);
        fields.write_signature("u");
        fields.write_u32(reply_serial);
        push_header_field_str(&mut fields, FIELD_SIGNATURE, "g", "s");
        let mut body = BodyWriter::new();
        body.write_string(value);
        finish_message(
            MessageType::MethodReturn,
            0,
            serial,
            &fields.into_bytes(),
            &body.into_bytes(),
        )
    }

    /// Decoded D-Bus v1 message header + raw body bytes.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct DecodedMessage {
        /// Message type.
        pub msg_type: MessageType,
        /// Header flags.
        pub flags: u8,
        /// Message serial number.
        pub serial: u32,
        /// Little-endian (`true`) or big-endian (`false`).
        pub little_endian: bool,
        /// `PATH` header field.
        pub path: Option<String>,
        /// `INTERFACE` header field.
        pub interface: Option<String>,
        /// `MEMBER` header field.
        pub member: Option<String>,
        /// `DESTINATION` header field.
        pub destination: Option<String>,
        /// `SENDER` header field.
        pub sender: Option<String>,
        /// `ERROR_NAME` header field.
        pub error_name: Option<String>,
        /// `REPLY_SERIAL` header field.
        pub reply_serial: Option<u32>,
        /// `SIGNATURE` header field.
        pub signature: Option<String>,
        /// Raw body bytes.
        pub body: Vec<u8>,
    }

    /// Reader for decoding D-Bus message bodies.
    pub struct BodyReader<'a> {
        buf: &'a [u8],
        pos: usize,
        le: bool,
    }

    impl<'a> BodyReader<'a> {
        /// Create a reader over `buf` with the given endianness.
        #[must_use]
        pub const fn new(buf: &'a [u8], little_endian: bool) -> Self {
            Self {
                buf,
                pos: 0,
                le: little_endian,
            }
        }

        fn align(&mut self, align: usize) -> io::Result<()> {
            let rem = self.pos % align;
            if rem != 0 {
                let pad = align - rem;
                if self.buf.len().saturating_sub(self.pos) < pad {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated padding",
                    ));
                }
                self.pos += pad;
            }
            Ok(())
        }

        /// Read a single byte (`y`).
        pub fn read_byte(&mut self) -> io::Result<u8> {
            let b = *self
                .buf
                .get(self.pos)
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "truncated byte"))?;
            self.pos += 1;
            Ok(b)
        }

        /// Read a `UINT32` (`u`).
        pub fn read_u32(&mut self) -> io::Result<u32> {
            self.align(4)?;
            let end = self
                .pos
                .checked_add(4)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "u32 offset overflow"))?;
            let slice = self
                .buf
                .get(self.pos..end)
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "truncated u32"))?;
            self.pos = end;
            let arr = [slice[0], slice[1], slice[2], slice[3]];
            Ok(if self.le {
                u32::from_le_bytes(arr)
            } else {
                u32::from_be_bytes(arr)
            })
        }

        /// Read a `BOOLEAN` (`b`).
        pub fn read_bool(&mut self) -> io::Result<bool> {
            match self.read_u32()? {
                0 => Ok(false),
                1 => Ok(true),
                other => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid D-Bus boolean {other}"),
                )),
            }
        }

        /// Read a `STRING` (`s`) or `OBJECT_PATH` (`o`).
        pub fn read_string(&mut self) -> io::Result<String> {
            let len = self.read_u32()? as usize;
            let end = self
                .pos
                .checked_add(len)
                .and_then(|v| v.checked_add(1))
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "string length overflow")
                })?;
            let slice = self
                .buf
                .get(self.pos..end)
                .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "truncated string"))?;
            if slice[len] != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "missing string NUL terminator",
                ));
            }
            let s = std::str::from_utf8(&slice[..len])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
                .to_string();
            self.pos = end;
            Ok(s)
        }

        /// Read a `SIGNATURE` (`g`).
        pub fn read_signature(&mut self) -> io::Result<String> {
            let len = usize::from(self.read_byte()?);
            let end = self
                .pos
                .checked_add(len)
                .and_then(|v| v.checked_add(1))
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "signature length overflow")
                })?;
            let slice = self.buf.get(self.pos..end).ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "truncated signature")
            })?;
            if slice[len] != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "missing signature NUL terminator",
                ));
            }
            let s = std::str::from_utf8(&slice[..len])
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
                .to_string();
            self.pos = end;
            Ok(s)
        }
    }

    /// Decode a complete D-Bus v1 wire message from `bytes`.
    pub fn decode_message(bytes: &[u8]) -> io::Result<DecodedMessage> {
        if bytes.len() < 16 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "D-Bus header shorter than 16 bytes",
            ));
        }
        let le = match bytes[0] {
            b'l' => true,
            b'B' => false,
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid D-Bus endian byte 0x{other:02x}"),
                ));
            }
        };
        let msg_type = MessageType::from_byte(bytes[1]).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown D-Bus message type {}", bytes[1]),
            )
        })?;
        let flags = bytes[2];
        if bytes[3] != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported D-Bus protocol version {}", bytes[3]),
            ));
        }
        let read_u32 = |off: usize| -> u32 {
            let arr = [bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]];
            if le {
                u32::from_le_bytes(arr)
            } else {
                u32::from_be_bytes(arr)
            }
        };
        let body_len = read_u32(4) as usize;
        let serial = read_u32(8);
        let fields_len = read_u32(12) as usize;

        let fields_end = 16usize
            .checked_add(fields_len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "fields length overflow"))?;
        let header_padded = fields_end
            .checked_add(7)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "header padding overflow"))?
            & !7;
        let total_len = header_padded
            .checked_add(body_len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "message length overflow"))?;
        if bytes.len() < total_len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated D-Bus message",
            ));
        }

        let mut msg = DecodedMessage {
            msg_type,
            flags,
            serial,
            little_endian: le,
            path: None,
            interface: None,
            member: None,
            destination: None,
            sender: None,
            error_name: None,
            reply_serial: None,
            signature: None,
            body: bytes[header_padded..total_len].to_vec(),
        };

        let mut fr = BodyReader::new(&bytes[16..fields_end], le);
        decode_header_fields(&mut fr, fields_len, &mut msg)?;
        Ok(msg)
    }

    fn decode_header_fields(
        fr: &mut BodyReader<'_>,
        fields_len: usize,
        msg: &mut DecodedMessage,
    ) -> io::Result<()> {
        while fr.pos < fields_len {
            fr.align(8)?;
            if fr.pos >= fields_len {
                break;
            }
            let code = fr.read_byte()?;
            let sig = fr.read_signature()?;
            match (code, sig.as_str()) {
                (FIELD_PATH, "o") => msg.path = Some(fr.read_string()?),
                (FIELD_INTERFACE, "s") => msg.interface = Some(fr.read_string()?),
                (FIELD_MEMBER, "s") => msg.member = Some(fr.read_string()?),
                (FIELD_ERROR_NAME, "s") => msg.error_name = Some(fr.read_string()?),
                (FIELD_DESTINATION, "s") => msg.destination = Some(fr.read_string()?),
                (FIELD_SENDER, "s") => msg.sender = Some(fr.read_string()?),
                (FIELD_SIGNATURE, "g") => msg.signature = Some(fr.read_signature()?),
                (FIELD_REPLY_SERIAL, "u") => msg.reply_serial = Some(fr.read_u32()?),
                (_, "s" | "o") => {
                    let _ = fr.read_string()?;
                }
                (_, "u") => {
                    let _ = fr.read_u32()?;
                }
                (_, "g") => {
                    let _ = fr.read_signature()?;
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unsupported header field {code} with signature '{sig}'"),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Read one framed D-Bus v1 message from `r`.
    pub fn read_message<R: io::Read>(r: &mut R) -> io::Result<DecodedMessage> {
        let mut head = [0u8; 16];
        r.read_exact(&mut head)?;
        let le = match head[0] {
            b'l' => true,
            b'B' => false,
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid D-Bus endian byte 0x{other:02x}"),
                ));
            }
        };
        let rd = |off: usize| -> usize {
            let arr = [head[off], head[off + 1], head[off + 2], head[off + 3]];
            (if le {
                u32::from_le_bytes(arr)
            } else {
                u32::from_be_bytes(arr)
            }) as usize
        };
        let body_len = rd(4);
        let fields_len = rd(12);
        // Cap single bus reply read to 1 MiB to protect against hostile peers.
        if fields_len > 64 * 1024 || body_len > 1024 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "D-Bus message exceeds size cap",
            ));
        }
        let header_padded = (16 + fields_len + 7) & !7;
        let rest_len = (header_padded - 16) + body_len;
        let mut full = Vec::with_capacity(16 + rest_len);
        full.extend_from_slice(&head);
        full.resize(16 + rest_len, 0);
        r.read_exact(&mut full[16..])?;
        decode_message(&full)
    }
}

/// Parse a `DBUS_SYSTEM_BUS_ADDRESS`-style address string and return the first
/// `unix:path=...` socket path, if present.
#[must_use]
pub fn parse_bus_address(addr: &str) -> Option<PathBuf> {
    for entry in addr.split(';') {
        let Some(params) = entry.trim().strip_prefix("unix:") else {
            continue;
        };
        for kv in params.split(',') {
            if let Some(raw_path) = kv.strip_prefix("path=") {
                if !raw_path.is_empty() {
                    return Some(PathBuf::from(unescape_bus_value(raw_path)));
                }
            }
        }
    }
    None
}

fn unescape_bus_value(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(b) = u8::from_str_radix(hex, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn encode_uid_hex(uid: u32) -> String {
    let dec = uid.to_string();
    let mut hex = String::with_capacity(dec.len() * 2);
    for b in dec.bytes() {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

#[cfg(unix)]
fn current_uid_hex() -> String {
    // BUG-40: Resolve EUID directly via libc::geteuid() instead of /proc/self/status.
    encode_uid_hex(sys::euid())
}

fn read_sasl_line<R: BufRead>(r: &mut R) -> io::Result<String> {
    let mut buf = Vec::new();
    let mut limited = r.by_ref().take((MAX_SASL_LINE_BYTES + 1) as u64);
    loop {
        match limited.read_until(b'\n', &mut buf) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF during D-Bus SASL handshake",
                ));
            }
            Ok(_) => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    if buf.len() > MAX_SASL_LINE_BYTES || !buf.ends_with(b"\n") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "D-Bus SASL response line exceeds maximum length",
        ));
    }
    String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn perform_sasl_external<W: Write, R: BufRead>(
    writer: &mut W,
    reader: &mut R,
    uid_hex: Option<&str>,
) -> io::Result<()> {
    // D-Bus Unix transport requires a leading NUL byte followed by SASL.
    writer.write_all(&[0])?;
    let mut sent_uid = false;
    let auth_cmd = match uid_hex {
        Some(hex) => {
            sent_uid = true;
            format!("AUTH EXTERNAL {hex}\r\n")
        }
        None => "AUTH EXTERNAL\r\n".to_string(),
    };
    writer.write_all(auth_cmd.as_bytes())?;
    writer.flush()?;

    for _ in 0..MAX_SASL_ROUNDS {
        let line = read_sasl_line(reader)?;
        if line.starts_with("OK ") {
            writer.write_all(b"BEGIN\r\n")?;
            writer.flush()?;
            return Ok(());
        }
        if line == "DATA\r\n" || line == "DATA\n" || line.starts_with("DATA ") {
            // BUG-40: Handle server SASL DATA challenge cleanly before reading OK.
            let resp = if sent_uid {
                "DATA\r\n".to_string()
            } else {
                sent_uid = true;
                match uid_hex {
                    Some(hex) => format!("DATA {hex}\r\n"),
                    None => "DATA\r\n".to_string(),
                }
            };
            writer.write_all(resp.as_bytes())?;
            writer.flush()?;
            continue;
        }
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("D-Bus SASL auth rejected: {}", line.trim()),
        ));
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "D-Bus SASL auth exceeded maximum challenge rounds",
    ))
}

#[cfg(unix)]
struct BusConn {
    stream: UnixStream,
    unique_name: String,
    next_serial: u32,
    inbound_buf: Vec<u8>,
}

struct SharedState {
    connected: AtomicBool,
    closing: AtomicBool,
    dropped: AtomicU64,
    unique_name: Mutex<Option<String>>,
}

impl SharedState {
    fn new(connected: bool, unique_name: Option<String>) -> Self {
        Self {
            connected: AtomicBool::new(connected),
            closing: AtomicBool::new(false),
            dropped: AtomicU64::new(0),
            unique_name: Mutex::new(unique_name),
        }
    }

    #[cfg(unix)]
    fn set_connected(&self, name: &str) {
        *self
            .unique_name
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(name.to_string());
        self.connected.store(true, Ordering::Release);
    }

    #[cfg(unix)]
    fn set_disconnected(&self) {
        self.connected.store(false, Ordering::Release);
        *self
            .unique_name
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }
}

#[cfg(unix)]
fn establish_connection(path: &Path) -> io::Result<BusConn> {
    let mut stream = UnixStream::connect(path)?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;

    let mut reader = BufReader::new(stream.try_clone()?);
    let uid_hex = current_uid_hex();
    perform_sasl_external(&mut stream, &mut reader, Some(uid_hex.as_str()))?;

    // Send Hello (serial 1) and wait for METHOD_RETURN with our unique bus name.
    let hello = wire::marshal_hello(1);
    stream.write_all(&hello)?;
    stream.flush()?;

    let reply = read_hello_reply(&mut reader)?;
    let leftover = reader.buffer().to_vec();
    Ok(BusConn {
        stream,
        unique_name: reply,
        next_serial: 2,
        inbound_buf: leftover,
    })
}

#[cfg(unix)]
fn drain_inbound(bus: &mut BusConn) -> io::Result<()> {
    bus.stream.set_nonblocking(true)?;
    let mut read_res = Ok(());
    let mut drained = 0usize;
    let mut tmp = [0u8; 4096];

    while drained < MAX_INBOUND_DRAIN_PER_TICK {
        match bus.stream.read(&mut tmp) {
            Ok(0) => {
                read_res = Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "D-Bus peer closed connection",
                ));
                break;
            }
            Ok(n) => {
                drained += n;
                if bus.inbound_buf.len().saturating_add(n) > MAX_INBOUND_BUF_BYTES {
                    read_res = Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "D-Bus inbound buffer limit exceeded",
                    ));
                    break;
                }
                bus.inbound_buf.extend_from_slice(&tmp[..n]);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => {
                read_res = Err(e);
                break;
            }
        }
    }
    let restore_res = bus.stream.set_nonblocking(false);
    read_res?;
    restore_res?;

    process_inbound_frames(bus)
}

#[cfg(unix)]
fn process_inbound_frames(bus: &mut BusConn) -> io::Result<()> {
    while bus.inbound_buf.len() >= 16 {
        let head = &bus.inbound_buf[..16];
        let le = match head[0] {
            b'l' => true,
            b'B' => false,
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid D-Bus endian byte 0x{other:02x}"),
                ));
            }
        };
        let rd = |off: usize| -> usize {
            let arr = [head[off], head[off + 1], head[off + 2], head[off + 3]];
            (if le {
                u32::from_le_bytes(arr)
            } else {
                u32::from_be_bytes(arr)
            }) as usize
        };
        let body_len = rd(4);
        let fields_len = rd(12);
        if fields_len > 64 * 1024 || body_len > 1024 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "inbound D-Bus message exceeds size cap",
            ));
        }
        let header_padded = 16usize
            .checked_add(fields_len)
            .and_then(|v| v.checked_add(7))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "header padding overflow"))?
            & !7;
        let total_len = header_padded
            .checked_add(body_len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "message length overflow"))?;
        if bus.inbound_buf.len() < total_len {
            break;
        }
        let msg = wire::decode_message(&bus.inbound_buf[..total_len])?;
        bus.inbound_buf.drain(..total_len);

        if msg.msg_type == wire::MessageType::MethodCall
            && (msg.flags & wire::FLAG_NO_REPLY_EXPECTED) == 0
            && msg.interface.as_deref() == Some(PEER_IFACE)
            && msg.member.as_deref() == Some("Ping")
        {
            let serial = bus.next_serial;
            bus.next_serial = bus.next_serial.wrapping_add(1).max(1);
            let pong = wire::marshal_method_return_empty(msg.serial, serial, msg.sender.as_deref());
            bus.stream.write_all(&pong)?;
            bus.stream.flush()?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn send_signal(bus: &mut BusConn, signal: &CupsSignal) -> io::Result<()> {
    drain_inbound(bus)?;
    let serial = bus.next_serial;
    bus.next_serial = bus.next_serial.wrapping_add(1).max(1);
    let wire_bytes = signal.marshal(serial);
    bus.stream.write_all(&wire_bytes)?;
    bus.stream.flush()
}

#[cfg(unix)]
fn worker_loop(
    path: &Path,
    initial_conn: BusConn,
    rx: &mpsc::Receiver<CupsSignal>,
    state: &SharedState,
    reconnect_backoff: Duration,
) {
    let mut conn: Option<BusConn> = Some(initial_conn);
    let mut next_reconnect_at: Option<Instant> = None;

    let mark_disconnected = |conn: &mut Option<BusConn>,
                             next_reconnect_at: &mut Option<Instant>| {
        *conn = None;
        state.set_disconnected();
        *next_reconnect_at = Instant::now().checked_add(reconnect_backoff);
    };

    let try_reconnect = |conn: &mut Option<BusConn>, next_reconnect_at: &mut Option<Instant>| {
        if state.closing.load(Ordering::Acquire) {
            return;
        }
        let due = next_reconnect_at.is_none_or(|t| Instant::now() >= t);
        if !due {
            return;
        }
        match establish_connection(path) {
            Ok(new_conn) => {
                state.set_connected(&new_conn.unique_name);
                *conn = Some(new_conn);
                *next_reconnect_at = None;
            }
            Err(_) => {
                *next_reconnect_at = Instant::now().checked_add(reconnect_backoff);
            }
        }
    };

    loop {
        if let Some(bus) = conn.as_mut() {
            if drain_inbound(bus).is_err() {
                mark_disconnected(&mut conn, &mut next_reconnect_at);
            }
        }

        match rx.recv_timeout(DRAIN_INTERVAL) {
            Ok(signal) => {
                if conn.is_none() {
                    try_reconnect(&mut conn, &mut next_reconnect_at);
                }
                if let Some(bus) = conn.as_mut() {
                    if send_signal(bus, &signal).is_err() {
                        mark_disconnected(&mut conn, &mut next_reconnect_at);
                        state.dropped.fetch_add(1, Ordering::Relaxed);
                    }
                } else {
                    state.dropped.fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if conn.is_none() {
                    try_reconnect(&mut conn, &mut next_reconnect_at);
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
}

/// Thread-safe `org.cups.cupsd.Notifier` D-Bus publisher.
///
/// Offloads socket I/O onto a bounded background worker thread so callers never
/// block on a slow or hung D-Bus daemon, drains inbound bus frames (including
/// `Peer.Ping`), and performs rate-limited automatic reconnection on transient
/// bus restarts (`BUG-94`). Degrades cleanly to a no-op when no system D-Bus
/// daemon is available.
pub struct Notifier {
    tx: Mutex<Option<mpsc::SyncSender<CupsSignal>>>,
    state: Arc<SharedState>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for Notifier {
    fn drop(&mut self) {
        self.state.closing.store(true, Ordering::Release);
        let _ = self
            .tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(handle) = self
            .worker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            let _ = handle.join();
        }
    }
}

impl std::fmt::Debug for Notifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let connected = self.is_connected();
        f.debug_struct("Notifier")
            .field("connected", &connected)
            .finish()
    }
}

impl Notifier {
    /// Create a no-op notifier that silently discards all emitted signals.
    #[must_use]
    pub fn noop() -> Self {
        Self {
            tx: Mutex::new(None),
            state: Arc::new(SharedState::new(false, None)),
            worker: Mutex::new(None),
        }
    }

    /// Connect to the system D-Bus (`$DBUS_SYSTEM_BUS_ADDRESS` or
    /// `/run/dbus/system_bus_socket`).
    ///
    /// Never fails: if the bus socket is absent or authentication fails (e.g.
    /// inside containers), returns a no-op [`Notifier`] where
    /// [`Self::is_connected`] is `false`.
    #[must_use]
    pub fn connect_system() -> Self {
        let path = std::env::var("DBUS_SYSTEM_BUS_ADDRESS")
            .ok()
            .and_then(|v| parse_bus_address(&v))
            .unwrap_or_else(|| PathBuf::from(SYSTEM_BUS_SOCKET));
        Self::connect_path(&path).unwrap_or_else(|_| Self::noop())
    }

    /// Connect to an explicit Unix-socket D-Bus daemon and perform the SASL
    /// `EXTERNAL` + `org.freedesktop.DBus.Hello` handshake.
    #[cfg(unix)]
    pub fn connect_path(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::connect_path_with_options(path, DEFAULT_QUEUE_CAPACITY, DEFAULT_RECONNECT_BACKOFF)
    }

    /// Connect to an explicit Unix-socket D-Bus daemon with custom bounded
    /// outbound queue capacity and automatic reconnect backoff (`BUG-94`).
    #[cfg(unix)]
    pub fn connect_path_with_options(
        path: impl AsRef<Path>,
        queue_capacity: usize,
        reconnect_backoff: Duration,
    ) -> io::Result<Self> {
        let path_buf = path.as_ref().to_path_buf();
        let initial_conn = establish_connection(&path_buf)?;
        let state = Arc::new(SharedState::new(
            true,
            Some(initial_conn.unique_name.clone()),
        ));
        let (tx, rx) = mpsc::sync_channel(queue_capacity.max(1));
        let worker_state = Arc::clone(&state);
        let handle = std::thread::Builder::new()
            .name("cups-dbus".into())
            .spawn(move || {
                worker_loop(
                    &path_buf,
                    initial_conn,
                    &rx,
                    &worker_state,
                    reconnect_backoff,
                );
            })?;
        Ok(Self {
            tx: Mutex::new(Some(tx)),
            state,
            worker: Mutex::new(Some(handle)),
        })
    }

    /// Connect stub for non-Unix platforms (always returns `Unsupported`).
    #[cfg(not(unix))]
    pub fn connect_path(_path: impl AsRef<Path>) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "D-Bus Unix sockets require Unix",
        ))
    }

    /// Connect stub for non-Unix platforms (always returns `Unsupported`).
    #[cfg(not(unix))]
    pub fn connect_path_with_options(
        _path: impl AsRef<Path>,
        _queue_capacity: usize,
        _reconnect_backoff: Duration,
    ) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "D-Bus Unix sockets require Unix",
        ))
    }

    /// `true` when backed by an active D-Bus daemon connection.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.state.connected.load(Ordering::Acquire)
    }

    /// Unique D-Bus connection name returned by `Hello` (e.g. `":1.42"`).
    #[must_use]
    pub fn unique_name(&self) -> Option<String> {
        self.state
            .unique_name
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Number of emitted signals dropped due to backpressure or disconnected backoff.
    #[must_use]
    pub fn dropped_count(&self) -> u64 {
        self.state.dropped.load(Ordering::Relaxed)
    }

    /// Queue a [`CupsSignal`] for non-blocking background emission on the bus.
    ///
    /// Returns `Ok(false)` in no-op/disconnected mode, `Ok(true)` when queued
    /// onto an active connection, or `Err(WouldBlock)` if the bounded outbound
    /// queue is full (never blocking the caller across socket I/O).
    #[cfg(unix)]
    pub fn emit(&self, signal: &CupsSignal) -> io::Result<bool> {
        let guard = self
            .tx
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(tx) = guard.as_ref() else {
            return Ok(false);
        };
        let connected = self.is_connected();
        match tx.try_send(signal.clone()) {
            Ok(()) => Ok(connected),
            Err(mpsc::TrySendError::Full(_)) => {
                self.state.dropped.fetch_add(1, Ordering::Relaxed);
                Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "D-Bus outbound queue full",
                ))
            }
            Err(mpsc::TrySendError::Disconnected(_)) => Ok(false),
        }
    }

    /// Emit stub for non-Unix platforms.
    #[cfg(not(unix))]
    pub fn emit(&self, _signal: &CupsSignal) -> io::Result<bool> {
        Ok(false)
    }

    /// Convenience helper to emit a server signal.
    pub fn emit_server(&self, kind: ServerEventKind, text: impl Into<String>) -> io::Result<bool> {
        self.emit(&CupsSignal::Server {
            kind,
            text: text.into(),
        })
    }

    /// Convenience helper to emit a printer signal.
    pub fn emit_printer(
        &self,
        kind: PrinterEventKind,
        payload: PrinterSignalPayload,
    ) -> io::Result<bool> {
        self.emit(&CupsSignal::Printer { kind, payload })
    }

    /// Convenience helper to emit a job signal.
    pub fn emit_job(&self, kind: JobEventKind, payload: JobSignalPayload) -> io::Result<bool> {
        self.emit(&CupsSignal::Job { kind, payload })
    }
}

#[cfg(unix)]
fn read_hello_reply<R: Read>(r: &mut R) -> io::Result<String> {
    // Allow a small number of unsolicited signals (e.g. NameAcquired) before Hello reply.
    for _ in 0..8 {
        let msg = wire::read_message(r)?;
        match msg.msg_type {
            wire::MessageType::MethodReturn if msg.reply_serial == Some(1) => {
                let mut br = wire::BodyReader::new(&msg.body, msg.little_endian);
                return br.read_string();
            }
            wire::MessageType::Error if msg.reply_serial == Some(1) => {
                return Err(io::Error::other(format!(
                    "D-Bus Hello error: {}",
                    msg.error_name.as_deref().unwrap_or("unknown")
                )));
            }
            _ => {}
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "D-Bus Hello reply not received",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn unique_sock(label: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "yindle-dbus-test-{}-{label}-{id}.sock",
            std::process::id()
        ))
    }

    #[test]
    fn signal_members_and_signatures() {
        let server_cases = [
            (ServerEventKind::Started, "ServerStarted"),
            (ServerEventKind::Stopped, "ServerStopped"),
            (ServerEventKind::Restarted, "ServerRestarted"),
            (ServerEventKind::Audit, "ServerAudit"),
        ];
        for (kind, name) in server_cases {
            let sig = CupsSignal::Server {
                kind,
                text: "msg".into(),
            };
            assert_eq!(sig.member(), name);
            assert_eq!(sig.signature(), "s");
        }

        let printer_cases = [
            (PrinterEventKind::Added, "PrinterAdded"),
            (PrinterEventKind::Deleted, "PrinterDeleted"),
            (PrinterEventKind::Modified, "PrinterModified"),
            (PrinterEventKind::Restarted, "PrinterRestarted"),
            (PrinterEventKind::Shutdown, "PrinterShutdown"),
            (PrinterEventKind::Stopped, "PrinterStopped"),
            (PrinterEventKind::StateChanged, "PrinterStateChanged"),
        ];
        for (kind, name) in printer_cases {
            let sig = CupsSignal::Printer {
                kind,
                payload: PrinterSignalPayload::default(),
            };
            assert_eq!(sig.member(), name);
            assert_eq!(sig.signature(), "sssusb");
        }

        let job_cases = [
            (JobEventKind::Created, "JobCreated"),
            (JobEventKind::Completed, "JobCompleted"),
            (JobEventKind::State, "JobState"),
            (JobEventKind::ConfigChanged, "JobConfigChanged"),
            (JobEventKind::Progress, "JobProgress"),
        ];
        for (kind, name) in job_cases {
            let sig = CupsSignal::Job {
                kind,
                payload: JobSignalPayload::default(),
            };
            assert_eq!(sig.member(), name);
            assert_eq!(sig.signature(), "sssusbuussu");
        }
    }

    #[test]
    fn marshal_and_decode_all_signal_types() {
        // 1. Server signal (also checks NUL stripping).
        let s_sig = CupsSignal::Server {
            kind: ServerEventKind::Started,
            text: "cupsd\0started".into(),
        };
        let raw = s_sig.marshal(0); // serial 0 promoted to 1
        let dec = wire::decode_message(&raw).unwrap();
        assert_eq!(dec.msg_type, wire::MessageType::Signal);
        assert_eq!(dec.flags, wire::FLAG_NO_REPLY_EXPECTED);
        assert_eq!(dec.serial, 1);
        assert_eq!(dec.path.as_deref(), Some(OBJECT_PATH));
        assert_eq!(dec.interface.as_deref(), Some(INTERFACE));
        assert_eq!(dec.member.as_deref(), Some("ServerStarted"));
        assert_eq!(dec.signature.as_deref(), Some("s"));
        let mut br = wire::BodyReader::new(&dec.body, dec.little_endian);
        assert_eq!(br.read_string().unwrap(), "cupsdstarted");

        // 2. Printer signal.
        let p_sig = CupsSignal::Printer {
            kind: PrinterEventKind::Added,
            payload: PrinterSignalPayload {
                text: "Printer office added".into(),
                printer_uri: "ipp://localhost:631/printers/office".into(),
                printer_name: "office".into(),
                printer_state: 3,
                printer_state_reasons: "none".into(),
                printer_is_accepting_jobs: true,
            },
        };
        let raw = p_sig.marshal(7);
        let dec = wire::decode_message(&raw).unwrap();
        assert_eq!(dec.member.as_deref(), Some("PrinterAdded"));
        assert_eq!(dec.signature.as_deref(), Some("sssusb"));
        let mut br = wire::BodyReader::new(&dec.body, dec.little_endian);
        assert_eq!(br.read_string().unwrap(), "Printer office added");
        assert_eq!(
            br.read_string().unwrap(),
            "ipp://localhost:631/printers/office"
        );
        assert_eq!(br.read_string().unwrap(), "office");
        assert_eq!(br.read_u32().unwrap(), 3);
        assert_eq!(br.read_string().unwrap(), "none");
        assert!(br.read_bool().unwrap());

        // 3. Job signal.
        let j_sig = CupsSignal::Job {
            kind: JobEventKind::Completed,
            payload: JobSignalPayload {
                printer: PrinterSignalPayload {
                    text: "Job #42 completed".into(),
                    printer_uri: "ipp://localhost:631/printers/office".into(),
                    printer_name: "office".into(),
                    printer_state: 3,
                    printer_state_reasons: "none".into(),
                    printer_is_accepting_jobs: false,
                },
                job_id: 42,
                job_state: 9,
                job_state_reasons: "job-completed-successfully".into(),
                job_name: "report.pdf".into(),
                job_impressions_completed: 5,
            },
        };
        let raw = j_sig.marshal(9);
        let dec = wire::decode_message(&raw).unwrap();
        assert_eq!(dec.member.as_deref(), Some("JobCompleted"));
        assert_eq!(dec.signature.as_deref(), Some("sssusbuussu"));
        let mut br = wire::BodyReader::new(&dec.body, dec.little_endian);
        assert_eq!(br.read_string().unwrap(), "Job #42 completed");
        assert_eq!(
            br.read_string().unwrap(),
            "ipp://localhost:631/printers/office"
        );
        assert_eq!(br.read_string().unwrap(), "office");
        assert_eq!(br.read_u32().unwrap(), 3);
        assert_eq!(br.read_string().unwrap(), "none");
        assert!(!br.read_bool().unwrap());
        assert_eq!(br.read_u32().unwrap(), 42);
        assert_eq!(br.read_u32().unwrap(), 9);
        assert_eq!(br.read_string().unwrap(), "job-completed-successfully");
        assert_eq!(br.read_string().unwrap(), "report.pdf");
        assert_eq!(br.read_u32().unwrap(), 5);
    }

    #[test]
    fn parse_bus_address_and_uid_status() {
        assert_eq!(
            parse_bus_address("unix:path=/run/dbus/system_bus_socket"),
            Some(PathBuf::from("/run/dbus/system_bus_socket"))
        );
        assert_eq!(
            parse_bus_address("tcp:host=127.0.0.1;unix:abstract=/tmp/x,path=/tmp/my%20bus.sock"),
            Some(PathBuf::from("/tmp/my bus.sock"))
        );
        assert_eq!(parse_bus_address("unix:path="), None);
        assert_eq!(parse_bus_address("tcp:host=localhost"), None);

        assert_eq!(encode_uid_hex(1000), "31303030");
        assert_eq!(encode_uid_hex(0), "30");
        #[cfg(unix)]
        assert_eq!(current_uid_hex(), encode_uid_hex(sys::euid()));
    }

    #[test]
    fn noop_and_missing_socket_degrade_gracefully() {
        let noop = Notifier::noop();
        assert!(!noop.is_connected());
        assert_eq!(noop.unique_name(), None);
        assert!(format!("{noop:?}").contains("connected: false"));
        assert!(!noop.emit_server(ServerEventKind::Started, "ok").unwrap());

        let missing = unique_sock("missing");
        assert!(Notifier::connect_path(&missing).is_err());

        // connect_system never panics even when bus is unavailable or available.
        let _sys = Notifier::connect_system();
    }

    #[test]
    fn mock_dbus_daemon_handshake_and_emit() {
        let sock = unique_sock("mock");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();

        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut nul = [0u8; 1];
            conn.read_exact(&mut nul).unwrap();
            assert_eq!(nul[0], 0);

            let mut reader = BufReader::new(conn.try_clone().unwrap());
            let mut auth = String::new();
            reader.read_line(&mut auth).unwrap();
            assert!(auth.starts_with("AUTH EXTERNAL"));

            conn.write_all(b"OK 0123456789abcdef\r\n").unwrap();
            conn.flush().unwrap();

            let mut begin = String::new();
            reader.read_line(&mut begin).unwrap();
            assert_eq!(begin, "BEGIN\r\n");

            // Read Hello method call.
            let hello = wire::read_message(&mut reader).unwrap();
            assert_eq!(hello.msg_type, wire::MessageType::MethodCall);
            assert_eq!(hello.member.as_deref(), Some("Hello"));
            assert_eq!(hello.destination.as_deref(), Some(DBUS_IFACE));

            // Send unsolicited NameAcquired signal first, then METHOD_RETURN.
            let extra = wire::marshal_signal(DBUS_PATH, DBUS_IFACE, "NameAcquired", "", &[], 1);
            conn.write_all(&extra).unwrap();
            let reply = wire::marshal_method_return_string(hello.serial, 2, ":1.77");
            conn.write_all(&reply).unwrap();
            conn.flush().unwrap();

            // Receive three emitted CUPS signals.
            let m1 = wire::read_message(&mut reader).unwrap();
            let m2 = wire::read_message(&mut reader).unwrap();
            let m3 = wire::read_message(&mut reader).unwrap();
            (m1, m2, m3)
        });

        let notifier = Notifier::connect_path(&sock).unwrap();
        assert!(notifier.is_connected());
        assert_eq!(notifier.unique_name().as_deref(), Some(":1.77"));
        assert!(format!("{notifier:?}").contains("connected: true"));

        assert!(notifier
            .emit_server(ServerEventKind::Started, "boot")
            .unwrap());
        assert!(notifier
            .emit_printer(
                PrinterEventKind::Modified,
                PrinterSignalPayload {
                    printer_name: "laser".into(),
                    ..Default::default()
                },
            )
            .unwrap());
        assert!(notifier
            .emit_job(
                JobEventKind::Created,
                JobSignalPayload {
                    job_id: 11,
                    ..Default::default()
                },
            )
            .unwrap());

        let (m1, m2, m3) = server.join().unwrap();
        assert_eq!(m1.member.as_deref(), Some("ServerStarted"));
        assert_eq!(m2.member.as_deref(), Some("PrinterModified"));
        assert_eq!(m3.member.as_deref(), Some("JobCreated"));

        // Server thread closed socket; background worker drains EOF and marks disconnected.
        let deadline = Instant::now() + Duration::from_secs(2);
        while notifier.is_connected() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!notifier.is_connected());
        assert!(!notifier
            .emit_server(ServerEventKind::Stopped, "bye2")
            .unwrap());

        let _ = std::fs::remove_file(&sock);
    }

    #[test]
    fn mock_dbus_auth_rejected_and_hello_error() {
        // Case 1: SASL rejected.
        let sock1 = unique_sock("rej");
        let _ = std::fs::remove_file(&sock1);
        let l1 = UnixListener::bind(&sock1).unwrap();
        let t1 = std::thread::spawn(move || {
            let (mut c, _) = l1.accept().unwrap();
            let mut nul = [0u8; 1];
            let _ = c.read_exact(&mut nul);
            let mut r = BufReader::new(c.try_clone().unwrap());
            let mut line = String::new();
            let _ = r.read_line(&mut line);
            let _ = c.write_all(b"REJECTED EXTERNAL\r\n");
        });
        assert!(Notifier::connect_path(&sock1).is_err());
        t1.join().unwrap();
        let _ = std::fs::remove_file(&sock1);

        // Case 2: Hello returns ERROR message.
        let sock2 = unique_sock("err");
        let _ = std::fs::remove_file(&sock2);
        let l2 = UnixListener::bind(&sock2).unwrap();
        let t2 = std::thread::spawn(move || {
            let (mut c, _) = l2.accept().unwrap();
            let mut nul = [0u8; 1];
            let _ = c.read_exact(&mut nul);
            let mut r = BufReader::new(c.try_clone().unwrap());
            let mut line = String::new();
            let _ = r.read_line(&mut line);
            let _ = c.write_all(b"OK 1234\r\n");
            line.clear();
            let _ = r.read_line(&mut line);
            let _ = wire::read_message(&mut r).unwrap();
            // Craft an ERROR reply with reply_serial = 1.
            let mut fields = wire::BodyWriter::new();
            fields.align(8);
            fields.write_byte(wire::FIELD_ERROR_NAME);
            fields.write_signature("s");
            fields.write_string("org.freedesktop.DBus.Error.Failed");
            fields.align(8);
            fields.write_byte(wire::FIELD_REPLY_SERIAL);
            fields.write_signature("u");
            fields.write_u32(1);
            fields.align(8);
            fields.write_byte(wire::FIELD_SENDER);
            fields.write_signature("s");
            fields.write_string("org.freedesktop.DBus");
            let fb = fields.into_bytes();
            let mut msg = vec![b'l', wire::MessageType::Error as u8, 0, 1];
            msg.extend_from_slice(&0u32.to_le_bytes());
            msg.extend_from_slice(&2u32.to_le_bytes());
            msg.extend_from_slice(&(u32::try_from(fb.len()).unwrap()).to_le_bytes());
            msg.extend_from_slice(&fb);
            while msg.len() % 8 != 0 {
                msg.push(0);
            }
            let _ = c.write_all(&msg);
        });
        assert!(Notifier::connect_path(&sock2).is_err());
        t2.join().unwrap();
        let _ = std::fs::remove_file(&sock2);
    }

    #[test]
    fn wire_decode_validation_and_big_endian() {
        assert!(wire::decode_message(&[0u8; 4]).is_err());
        assert!(wire::decode_message(&[b'x'; 16]).is_err());
        assert!(
            wire::decode_message(&[b'l', 99, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]).is_err()
        );
        assert!(
            wire::decode_message(&[b'l', 4, 0, 2, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]).is_err()
        );
        assert!(
            wire::decode_message(&[b'l', 4, 0, 1, 10, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]).is_err()
        );

        // Big-endian empty signal message.
        let be = [
            b'B', 4, 1, 1, 0, 0, 0, 4, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 1,
        ];
        let dec = wire::decode_message(&be).unwrap();
        assert!(!dec.little_endian);
        assert_eq!(dec.serial, 5);
        let mut br = wire::BodyReader::new(&dec.body, false);
        assert!(br.read_bool().unwrap());

        // Invalid boolean value in body.
        let mut bad_bool = wire::BodyReader::new(&[2, 0, 0, 0], true);
        assert!(bad_bool.read_bool().is_err());

        // Missing NUL terminator in string / signature.
        let mut bad_str = wire::BodyReader::new(&[1, 0, 0, 0, b'a', b'X'], true);
        assert!(bad_str.read_string().is_err());
        let mut bad_sig = wire::BodyReader::new(&[1, b's', b'X'], true);
        assert!(bad_sig.read_signature().is_err());

        // Oversized message rejected in read_message.
        let mut big = [0u8; 16];
        big[0] = b'l';
        big[1] = 4;
        big[3] = 1;
        big[12..16].copy_from_slice(&(100_000u32).to_le_bytes());
        assert!(wire::read_message(&mut &big[..]).is_err());

        // Invalid endian byte & big-endian read_message.
        let mut bad_end = [0u8; 16];
        bad_end[0] = b'?';
        assert!(wire::read_message(&mut &bad_end[..]).is_err());
        let be_msg = wire::read_message(&mut &be[..]).unwrap();
        assert!(!be_msg.little_endian);

        // Truncated padding / string / signature in BodyReader.
        let mut trunc_pad = wire::BodyReader::new(&[1u8, 2], true);
        let _ = trunc_pad.read_byte().unwrap();
        assert!(trunc_pad.read_u32().is_err());
        let mut trunc_str = wire::BodyReader::new(&[10, 0, 0, 0, b'a'], true);
        assert!(trunc_str.read_string().is_err());
        let mut trunc_sig = wire::BodyReader::new(&[5, b's'], true);
        assert!(trunc_sig.read_signature().is_err());

        // Unknown header fields ("s", "u", "g") skipped; unknown signature rejected.
        let mut custom_fields = wire::BodyWriter::new();
        custom_fields.align(8);
        custom_fields.write_byte(99);
        custom_fields.write_signature("s");
        custom_fields.write_string("extra");
        custom_fields.align(8);
        custom_fields.write_byte(98);
        custom_fields.write_signature("u");
        custom_fields.write_u32(7);
        custom_fields.align(8);
        custom_fields.write_byte(97);
        custom_fields.write_signature("g");
        custom_fields.write_signature("y");
        let fb = custom_fields.into_bytes();
        let mut pkt = vec![b'l', 4, 1, 1, 0, 0, 0, 0, 1, 0, 0, 0];
        pkt.extend_from_slice(&(u32::try_from(fb.len()).unwrap()).to_le_bytes());
        pkt.extend_from_slice(&fb);
        while pkt.len() % 8 != 0 {
            pkt.push(0);
        }
        assert!(wire::decode_message(&pkt).is_ok());

        let mut bad_field = wire::BodyWriter::new();
        bad_field.align(8);
        bad_field.write_byte(99);
        bad_field.write_signature("t");
        let bfb = bad_field.into_bytes();
        let mut bad_pkt = vec![b'l', 4, 1, 1, 0, 0, 0, 0, 1, 0, 0, 0];
        bad_pkt.extend_from_slice(&(u32::try_from(bfb.len()).unwrap()).to_le_bytes());
        bad_pkt.extend_from_slice(&bfb);
        while bad_pkt.len() % 8 != 0 {
            bad_pkt.push(0);
        }
        assert!(wire::decode_message(&bad_pkt).is_err());

        // read_hello_reply fails cleanly if no reply arrives within 8 messages.
        let mut flood = Vec::new();
        for s in 1..=8 {
            flood.extend_from_slice(&wire::marshal_signal(
                DBUS_PATH,
                DBUS_IFACE,
                "Ping",
                "",
                &[],
                s,
            ));
        }
        assert!(read_hello_reply(&mut &flood[..]).is_err());
    }

    #[test]
    fn bug_40_sasl_data_challenge_and_sys_euid() {
        // 1. Direct SASL EXTERNAL handshake where server responds with DATA challenge
        //    even after initial response, AND where client had no initial response.
        let mut client_out = Vec::new();
        let mut server_in = io::Cursor::new(b"DATA\r\nOK deadbeef\r\n".as_slice());
        perform_sasl_external(&mut client_out, &mut server_in, None).unwrap();
        assert_eq!(client_out, b"\0AUTH EXTERNAL\r\nDATA\r\nBEGIN\r\n");

        // 2. End-to-end mock daemon issuing DATA challenge on Unix socket.
        let sock = unique_sock("bug40-data");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();
        let expected_hex = encode_uid_hex(sys::euid());

        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut nul = [0u8; 1];
            conn.read_exact(&mut nul).unwrap();
            assert_eq!(nul[0], 0);
            let mut r = BufReader::new(conn.try_clone().unwrap());
            let mut auth = String::new();
            r.read_line(&mut auth).unwrap();
            assert_eq!(auth, format!("AUTH EXTERNAL {expected_hex}\r\n"));

            // Issue DATA challenge -> client replies DATA\r\n -> server sends OK.
            conn.write_all(b"DATA\r\n").unwrap();
            conn.flush().unwrap();
            let mut data_resp = String::new();
            r.read_line(&mut data_resp).unwrap();
            assert_eq!(data_resp, "DATA\r\n");

            conn.write_all(b"OK cafebabe\r\n").unwrap();
            conn.flush().unwrap();
            let mut begin = String::new();
            r.read_line(&mut begin).unwrap();
            assert_eq!(begin, "BEGIN\r\n");

            let hello = wire::read_message(&mut r).unwrap();
            let reply = wire::marshal_method_return_string(hello.serial, 2, ":1.40");
            conn.write_all(&reply).unwrap();
            conn.flush().unwrap();
            // Keep the mock daemon connection open until the test drops `notifier`,
            // avoiding a race where EOF disconnects before `is_connected()` is asserted.
            let mut eof = [0u8; 1];
            let _ = r.read(&mut eof);
        });

        let notifier = Notifier::connect_path(&sock).unwrap();
        assert!(notifier.is_connected());
        assert_eq!(notifier.unique_name().as_deref(), Some(":1.40"));
        drop(notifier);
        server.join().unwrap();
        let _ = std::fs::remove_file(&sock);

        // 3. Infinite DATA loop rejected cleanly after MAX_SASL_ROUNDS.
        let mut loop_out = Vec::new();
        let mut loop_in = io::Cursor::new(b"DATA\r\nDATA\r\nDATA\r\nDATA\r\nDATA\r\n".as_slice());
        let err = perform_sasl_external(&mut loop_out, &mut loop_in, Some("30")).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn bug_94_sasl_line_cap_and_decode_overflow() {
        // 1. Oversized SASL response line (> MAX_SASL_LINE_BYTES) is rejected cleanly.
        let sock = unique_sock("bug94-sasl-cap");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut nul = [0u8; 1];
            let _ = conn.read_exact(&mut nul);
            let mut r = BufReader::new(conn.try_clone().unwrap());
            let mut line = String::new();
            let _ = r.read_line(&mut line);
            let mut huge = vec![b'A'; MAX_SASL_LINE_BYTES + 256];
            huge.extend_from_slice(b"\r\n");
            let _ = conn.write_all(&huge);
        });
        let err = Notifier::connect_path(&sock).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        server.join().unwrap();
        let _ = std::fs::remove_file(&sock);

        // 2. Extreme fields_len values never panic on padding arithmetic overflow.
        let mut pkt = [0u8; 16];
        pkt[0] = b'l';
        pkt[1] = wire::MessageType::Signal as u8;
        pkt[3] = 1;
        pkt[12..16].copy_from_slice(&(u32::MAX - 16).to_le_bytes());
        assert!(wire::decode_message(&pkt).is_err());
        pkt[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(wire::decode_message(&pkt).is_err());
    }

    #[test]
    fn bug_94_inbound_drain_peer_ping_and_auto_reconnect() {
        let sock = unique_sock("bug94-reconnect");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();

        let handshake = |conn: &mut UnixStream, unique_name: &str| -> BufReader<UnixStream> {
            let mut nul = [0u8; 1];
            conn.read_exact(&mut nul).unwrap();
            let mut r = BufReader::new(conn.try_clone().unwrap());
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            conn.write_all(b"OK 1111\r\n").unwrap();
            conn.flush().unwrap();
            line.clear();
            r.read_line(&mut line).unwrap();
            assert_eq!(line, "BEGIN\r\n");
            let hello = wire::read_message(&mut r).unwrap();
            let reply = wire::marshal_method_return_string(hello.serial, 1, unique_name);
            conn.write_all(&reply).unwrap();
            conn.flush().unwrap();
            r
        };

        let server = std::thread::spawn(move || {
            // Connection 1: send unsolicited NameAcquired + Peer.Ping, verify Pong reply,
            // receive signal 1, then drop connection to simulate dbus-daemon restart.
            let (mut c1, _) = listener.accept().unwrap();
            let mut r1 = handshake(&mut c1, ":1.10");

            // Send unsolicited NameAcquired signal and a Peer.Ping method call.
            let acquired = wire::marshal_signal(DBUS_PATH, DBUS_IFACE, "NameAcquired", "", &[], 2);
            c1.write_all(&acquired).unwrap();

            let mut ping_fields = wire::BodyWriter::new();
            ping_fields.align(8);
            ping_fields.write_byte(wire::FIELD_PATH);
            ping_fields.write_signature("o");
            ping_fields.write_string(OBJECT_PATH);
            ping_fields.align(8);
            ping_fields.write_byte(wire::FIELD_INTERFACE);
            ping_fields.write_signature("s");
            ping_fields.write_string(PEER_IFACE);
            ping_fields.align(8);
            ping_fields.write_byte(wire::FIELD_MEMBER);
            ping_fields.write_signature("s");
            ping_fields.write_string("Ping");
            ping_fields.align(8);
            ping_fields.write_byte(wire::FIELD_SENDER);
            ping_fields.write_signature("s");
            ping_fields.write_string(":1.0");
            let pfb = ping_fields.into_bytes();
            let mut ping = vec![b'l', wire::MessageType::MethodCall as u8, 0, 1];
            ping.extend_from_slice(&0u32.to_le_bytes());
            ping.extend_from_slice(&99u32.to_le_bytes());
            ping.extend_from_slice(&(u32::try_from(pfb.len()).unwrap()).to_le_bytes());
            ping.extend_from_slice(&pfb);
            while ping.len() % 8 != 0 {
                ping.push(0);
            }
            c1.write_all(&ping).unwrap();
            c1.flush().unwrap();

            // Client worker should answer Peer.Ping with METHOD_RETURN reply_serial=99.
            let ping_reply = wire::read_message(&mut r1).unwrap();
            assert_eq!(ping_reply.msg_type, wire::MessageType::MethodReturn);
            assert_eq!(ping_reply.reply_serial, Some(99));
            assert_eq!(ping_reply.destination.as_deref(), Some(":1.0"));

            // Receive signal 1, then drop c1 to force reconnect.
            let s1 = wire::read_message(&mut r1).unwrap();
            assert_eq!(s1.member.as_deref(), Some("ServerStarted"));
            drop(r1);
            drop(c1);

            // Connection 2: accept automatic reconnect and receive signal 2.
            let (mut c2, _) = listener.accept().unwrap();
            let mut r2 = handshake(&mut c2, ":1.20");
            let s2 = wire::read_message(&mut r2).unwrap();
            assert_eq!(s2.member.as_deref(), Some("ServerRestarted"));
        });

        let notifier =
            Notifier::connect_path_with_options(&sock, 16, Duration::from_millis(30)).unwrap();
        assert_eq!(notifier.unique_name().as_deref(), Some(":1.10"));

        // Allow Peer.Ping to be answered before emitting signal 1 so order is deterministic.
        std::thread::sleep(Duration::from_millis(120));
        assert!(notifier
            .emit_server(ServerEventKind::Started, "first")
            .unwrap());

        // Wait for automatic reconnect to connection 2 (":1.20").
        let deadline = Instant::now() + Duration::from_secs(3);
        while notifier.unique_name().as_deref() != Some(":1.20") && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(notifier.unique_name().as_deref(), Some(":1.20"));

        assert!(notifier
            .emit_server(ServerEventKind::Restarted, "second")
            .unwrap());

        server.join().unwrap();
        drop(notifier);
        let _ = std::fs::remove_file(&sock);
    }

    #[test]
    fn bug_94_emit_never_blocks_and_enforces_bounded_queue() {
        let sock = unique_sock("bug94-nonblock");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();
        let release = Arc::new(AtomicBool::new(false));
        let release_srv = Arc::clone(&release);

        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut nul = [0u8; 1];
            conn.read_exact(&mut nul).unwrap();
            let mut r = BufReader::new(conn.try_clone().unwrap());
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            conn.write_all(b"OK 2222\r\n").unwrap();
            conn.flush().unwrap();
            line.clear();
            r.read_line(&mut line).unwrap();
            let hello = wire::read_message(&mut r).unwrap();
            let reply = wire::marshal_method_return_string(hello.serial, 1, ":1.55");
            conn.write_all(&reply).unwrap();
            conn.flush().unwrap();

            // Hold socket open without reading until test finishes.
            while !release_srv.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(10));
            }
        });

        let notifier =
            Notifier::connect_path_with_options(&sock, 2, Duration::from_secs(5)).unwrap();
        let big_payload = "x".repeat(32 * 1024);
        let start = Instant::now();
        let mut saw_would_block = false;
        for _ in 0..64 {
            match notifier.emit_server(ServerEventKind::Audit, big_payload.clone()) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    saw_would_block = true;
                    break;
                }
                Err(e) => panic!("unexpected emit error: {e}"),
            }
        }
        // Must return in well under IO_TIMEOUT (2s) — never blocks caller!
        assert!(start.elapsed() < Duration::from_millis(500));
        assert!(
            saw_would_block,
            "expected bounded queue WouldBlock backpressure"
        );
        assert!(notifier.dropped_count() >= 1);

        release.store(true, Ordering::Release);
        server.join().unwrap();
        drop(notifier);
        let _ = std::fs::remove_file(&sock);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn coverage_wire_sasl_inbound_reconnect_and_disconnected_emit() {
        use std::os::unix::net::UnixStream;

        struct ScriptedReader {
            step: usize,
            fail_hard: bool,
        }
        impl Read for ScriptedReader {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.step += 1;
                if self.fail_hard {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken"));
                }
                if self.step == 1 {
                    Err(io::Error::new(io::ErrorKind::Interrupted, "eintr"))
                } else {
                    let msg = b"OK 1234\r\n";
                    buf[..msg.len()].copy_from_slice(msg);
                    Ok(msg.len())
                }
            }
        }

        // 1. Percent-escaped unix socket path in parse_bus_address (valid and invalid %ZZ).
        assert_eq!(
            parse_bus_address("unix:path=/run/dbus/my%20bus%2F1"),
            Some(PathBuf::from("/run/dbus/my bus/1"))
        );
        assert_eq!(
            parse_bus_address("unix:path=/run/dbus/bad%ZZpath"),
            Some(PathBuf::from("/run/dbus/bad%ZZpath"))
        );

        // 2. decode_header_fields trailing alignment padding (fr.pos >= fields_len break).
        // Build a minimal LE signal whose header fields array ends with trailing padding bytes
        // included in fields_len.
        let mut hdr = Vec::new();
        hdr.extend_from_slice(&[b'l', wire::MessageType::Signal as u8, 0, 1]);
        hdr.extend_from_slice(&0u32.to_le_bytes()); // body_len
        hdr.extend_from_slice(&1u32.to_le_bytes()); // serial
                                                    // FIELD_SIGNATURE (code 8, sig "g\0", empty val "\0") + 2 trailing pad bytes = 8 bytes
        let fields: [u8; 8] = [8, 1, b'g', 0, 0, 0, 0, 0];
        hdr.extend_from_slice(&(u32::try_from(fields.len()).unwrap()).to_le_bytes());
        hdr.extend_from_slice(&fields);
        let decoded_pad = wire::decode_message(&hdr).expect("trailing field padding");
        assert_eq!(decoded_pad.signature.as_deref(), Some(""));

        // 3. read_sasl_line: EOF, EINTR retry, and non-EINTR I/O error.
        let mut eof_r = BufReader::new(io::Cursor::new(Vec::<u8>::new()));
        assert_eq!(
            read_sasl_line(&mut eof_r).unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );

        let mut eintr_r = BufReader::new(ScriptedReader {
            step: 0,
            fail_hard: false,
        });
        assert_eq!(read_sasl_line(&mut eintr_r).unwrap(), "OK 1234\r\n");
        let mut err_r = BufReader::new(ScriptedReader {
            step: 0,
            fail_hard: true,
        });
        assert_eq!(
            read_sasl_line(&mut err_r).unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );

        // 4. process_inbound_frames: big-endian frame, partial frame, invalid endian, oversized cap.
        let (a, _b) = UnixStream::pair().unwrap();
        let mut bus = BusConn {
            stream: a,
            unique_name: ":1.1".into(),
            next_serial: 2,
            inbound_buf: Vec::new(),
        };

        // Big-endian complete empty signal frame (no Ping reply needed).
        let mut be_msg = vec![b'B', wire::MessageType::Signal as u8, 0, 1];
        be_msg.extend_from_slice(&0u32.to_be_bytes()); // body_len
        be_msg.extend_from_slice(&7u32.to_be_bytes()); // serial
        be_msg.extend_from_slice(&0u32.to_be_bytes()); // fields_len
        bus.inbound_buf.extend_from_slice(&be_msg);
        process_inbound_frames(&mut bus).expect("big-endian frame");
        assert_eq!(bus.inbound_buf, Vec::<u8>::new());

        // Partial frame (16-byte header claiming body_len=100, but 0 body bytes buffered) -> breaks cleanly.
        let mut partial = vec![b'l', wire::MessageType::Signal as u8, 0, 1];
        partial.extend_from_slice(&100u32.to_le_bytes());
        partial.extend_from_slice(&8u32.to_le_bytes());
        partial.extend_from_slice(&0u32.to_le_bytes());
        bus.inbound_buf = partial;
        process_inbound_frames(&mut bus).expect("partial frame waits");
        assert_eq!(bus.inbound_buf.len(), 16);

        // Oversized body_len > 1 MiB rejected.
        let mut oversized = vec![b'l', wire::MessageType::Signal as u8, 0, 1];
        oversized.extend_from_slice(&(2u32 * 1024 * 1024).to_le_bytes());
        oversized.extend_from_slice(&9u32.to_le_bytes());
        oversized.extend_from_slice(&0u32.to_le_bytes());
        bus.inbound_buf = oversized;
        assert_eq!(
            process_inbound_frames(&mut bus).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        // Invalid endian byte rejected.
        bus.inbound_buf = vec![b'X'; 16];
        assert_eq!(
            process_inbound_frames(&mut bus).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        // 5. drain_inbound buffer limit exceeded (> MAX_INBOUND_BUF_BYTES).
        let (c_read, mut c_write) = UnixStream::pair().unwrap();
        let mut bus_big = BusConn {
            stream: c_read,
            unique_name: ":1.2".into(),
            next_serial: 2,
            inbound_buf: vec![0u8; MAX_INBOUND_BUF_BYTES],
        };
        c_write.write_all(b"1234").unwrap();
        assert_eq!(
            drain_inbound(&mut bus_big).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        // 6. Notifier::emit when worker receiver disconnected returns Ok(false).
        let (tx_dead, rx_dead) = mpsc::sync_channel(1);
        drop(rx_dead);
        let dead_notifier = Notifier {
            tx: Mutex::new(Some(tx_dead)),
            state: Arc::new(SharedState::new(true, Some(":1.9".into()))),
            worker: Mutex::new(None),
        };
        assert!(!dead_notifier
            .emit_server(ServerEventKind::Audit, "dead")
            .unwrap());

        // 7. Worker reconnect failure backoff when socket disappears after disconnect,
        //    plus state.closing short-circuit in try_reconnect.
        let sock = unique_sock("cov-reconnect-fail");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).unwrap();
        let sock_srv = sock.clone();
        let srv = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut nul = [0u8; 1];
            conn.read_exact(&mut nul).unwrap();
            let mut r = BufReader::new(conn.try_clone().unwrap());
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            conn.write_all(b"OK 7777\r\n").unwrap();
            conn.flush().unwrap();
            line.clear();
            r.read_line(&mut line).unwrap();
            let hello = wire::read_message(&mut r).unwrap();
            let reply = wire::marshal_method_return_string(hello.serial, 1, ":1.77");
            conn.write_all(&reply).unwrap();
            conn.flush().unwrap();
            // Drop connection AND unlink socket so reconnect attempts fail!
            drop(r);
            drop(conn);
            drop(listener);
            let _ = std::fs::remove_file(&sock_srv);
        });
        let n = Notifier::connect_path_with_options(&sock, 8, Duration::from_millis(10)).unwrap();
        srv.join().unwrap();
        // Wait briefly for worker to observe EOF and fail reconnect once.
        std::thread::sleep(Duration::from_millis(90));
        assert!(!n.is_connected());
        // Emitting while disconnected exercises the disconnected drop branch and failed reconnect.
        let _ = n.emit_server(ServerEventKind::Audit, "offline");
        std::thread::sleep(Duration::from_millis(40));
        assert!(n.dropped_count() >= 1);
        // Set closing=true briefly before drop so timeout-triggered try_reconnect hits closing check.
        n.state.closing.store(true, Ordering::Release);
        std::thread::sleep(Duration::from_millis(60));
        drop(n);
    }
}

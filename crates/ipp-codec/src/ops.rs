//! IPP operation and status code constants, mirroring `cups/ipp.h`.

#![allow(non_upper_case_globals)]

pub mod op {
    pub const PRINT_JOB: u16 = 0x0002;
    pub const PRINT_URI: u16 = 0x0003;
    pub const VALIDATE_JOB: u16 = 0x0004;
    pub const CREATE_JOB: u16 = 0x0005;
    pub const SEND_DOCUMENT: u16 = 0x0006;
    pub const SEND_URI: u16 = 0x0007;
    pub const CANCEL_JOB: u16 = 0x0008;
    pub const GET_JOB_ATTRIBUTES: u16 = 0x0009;
    pub const GET_JOBS: u16 = 0x000a;
    pub const GET_PRINTER_ATTRIBUTES: u16 = 0x000b;
    pub const HOLD_JOB: u16 = 0x000c;
    pub const RELEASE_JOB: u16 = 0x000d;
    pub const RESTART_JOB: u16 = 0x000e;
    pub const PAUSE_PRINTER: u16 = 0x0010;
    pub const RESUME_PRINTER: u16 = 0x0011;
    pub const PURGE_JOBS: u16 = 0x0012;
    pub const SET_PRINTER_ATTRIBUTES: u16 = 0x0013;
    pub const SET_JOB_ATTRIBUTES: u16 = 0x0014;
    pub const GET_PRINTER_SUPPORTED_VALUES: u16 = 0x0015;
    pub const CREATE_PRINTER_SUBSCRIPTIONS: u16 = 0x0016;
    pub const CREATE_JOB_SUBSCRIPTIONS: u16 = 0x0017;
    pub const GET_SUBSCRIPTION_ATTRIBUTES: u16 = 0x0018;
    pub const GET_SUBSCRIPTIONS: u16 = 0x0019;
    pub const RENEW_SUBSCRIPTION: u16 = 0x001a;
    pub const CANCEL_SUBSCRIPTION: u16 = 0x001b;
    pub const GET_NOTIFICATIONS: u16 = 0x001c;
    pub const SEND_NOTIFICATIONS: u16 = 0x001d;
    pub const GET_RESOURCE_ATTRIBUTES: u16 = 0x001e;
    pub const GET_RESOURCE_DATA: u16 = 0x001f;
    pub const GET_RESOURCES: u16 = 0x0020;
    pub const GET_PRINT_SUPPORT_FILES: u16 = 0x0021;
    pub const ENABLE_PRINTER: u16 = 0x0022;
    pub const DISABLE_PRINTER: u16 = 0x0023;
    pub const PAUSE_PRINTER_AFTER_CURRENT_JOB: u16 = 0x0024;
    pub const HOLD_NEW_JOBS: u16 = 0x0025;
    pub const RELEASE_HELD_NEW_JOBS: u16 = 0x0026;
    pub const DEACTIVATE_PRINTER: u16 = 0x0027;
    pub const ACTIVATE_PRINTER: u16 = 0x0028;
    pub const RESTART_PRINTER: u16 = 0x0029;
    pub const SHUTDOWN_PRINTER: u16 = 0x002a;
    pub const STARTUP_PRINTER: u16 = 0x002b;
    pub const REPROCESS_JOB: u16 = 0x002c;
    pub const CANCEL_CURRENT_JOB: u16 = 0x002d;
    pub const SUSPEND_CURRENT_JOB: u16 = 0x002e;
    pub const RESUME_JOB: u16 = 0x002f;
    pub const PROMOTE_JOB: u16 = 0x0030;
    pub const SCHEDULE_JOB_AFTER: u16 = 0x0031;
    pub const CANCEL_DOCUMENT: u16 = 0x0033;
    pub const GET_DOCUMENT_ATTRIBUTES: u16 = 0x0034;
    pub const GET_DOCUMENTS: u16 = 0x0035;
    pub const DELETE_DOCUMENT: u16 = 0x0036;
    pub const SET_DOCUMENT_ATTRIBUTES: u16 = 0x0037;
    pub const CANCEL_JOBS: u16 = 0x0038;
    pub const CANCEL_MY_JOBS: u16 = 0x0039;
    pub const RESUBMIT_JOB: u16 = 0x003a;
    pub const CLOSE_JOB: u16 = 0x003b;
    pub const IDENTIFY_PRINTER: u16 = 0x003c;
    pub const VALIDATE_DOCUMENT: u16 = 0x003d;
    pub const ADD_DOCUMENT_IMAGES: u16 = 0x003e;
    pub const ACKNOWLEDGE_DOCUMENT: u16 = 0x003f;
    pub const ACKNOWLEDGE_IDENTIFY_PRINTER: u16 = 0x0040;
    pub const ACKNOWLEDGE_JOB: u16 = 0x0041;
    pub const FETCH_DOCUMENT: u16 = 0x0042;
    pub const FETCH_JOB: u16 = 0x0043;
    pub const GET_OUTPUT_DEVICE_ATTRIBUTES: u16 = 0x0044;
    pub const UPDATE_ACTIVE_JOBS: u16 = 0x0045;
    pub const DEREGISTER_OUTPUT_DEVICE: u16 = 0x0046;
    pub const UPDATE_DOCUMENT_STATUS: u16 = 0x0047;
    pub const UPDATE_JOB_STATUS: u16 = 0x0048;
    pub const UPDATE_OUTPUT_DEVICE_ATTRIBUTES: u16 = 0x0049;
    pub const GET_NEXT_DOCUMENT_DATA: u16 = 0x004a;
    pub const ALLOCATE_PRINTER_RESOURCES: u16 = 0x004b;
    pub const CREATE_PRINTER: u16 = 0x004c;
    pub const DEALLOCATE_PRINTER_RESOURCES: u16 = 0x004d;
    pub const DELETE_PRINTER: u16 = 0x004e;
    pub const GET_PRINTERS: u16 = 0x004f;
    pub const SHUTDOWN_ONE_PRINTER: u16 = 0x0050;
    pub const STARTUP_ONE_PRINTER: u16 = 0x0051;
    pub const CANCEL_RESOURCE: u16 = 0x0052;
    pub const CREATE_RESOURCE: u16 = 0x0053;
    pub const INSTALL_RESOURCE: u16 = 0x0054;
    pub const SEND_RESOURCE_DATA: u16 = 0x0055;
    pub const SET_RESOURCE_ATTRIBUTES: u16 = 0x0056;
    pub const CREATE_RESOURCE_SUBSCRIPTIONS: u16 = 0x0057;
    pub const CREATE_SYSTEM_SUBSCRIPTIONS: u16 = 0x0058;
    pub const DISABLE_ALL_PRINTERS: u16 = 0x0059;
    pub const ENABLE_ALL_PRINTERS: u16 = 0x005a;
    pub const GET_SYSTEM_ATTRIBUTES: u16 = 0x005b;
    pub const GET_SYSTEM_SUPPORTED_VALUES: u16 = 0x005c;
    pub const PAUSE_ALL_PRINTERS: u16 = 0x005d;
    pub const PAUSE_ALL_PRINTERS_AFTER_CURRENT_JOB: u16 = 0x005e;
    pub const REGISTER_OUTPUT_DEVICE: u16 = 0x005f;
    pub const RESTART_SYSTEM: u16 = 0x0060;
    pub const RESUME_ALL_PRINTERS: u16 = 0x0061;
    pub const SET_SYSTEM_ATTRIBUTES: u16 = 0x0062;
    pub const SHUTDOWN_ALL_PRINTERS: u16 = 0x0063;
    pub const STARTUP_ALL_PRINTERS: u16 = 0x0064;

    /// `IPP_ANY_OPERATION` — `<Limit All>` in `<Policy>` (0xffffffff).
    pub const ANY_OPERATION: u32 = 0xffff_ffff;

    /// CUPS private operations start at `0x4000`.
    pub const PRIVATE: u16 = 0x4000;
    pub const CUPS_GET_DEFAULT: u16 = 0x4001;
    pub const CUPS_GET_PRINTERS: u16 = 0x4002;
    pub const CUPS_ADD_MODIFY_PRINTER: u16 = 0x4003;
    pub const CUPS_DELETE_PRINTER: u16 = 0x4004;
    pub const CUPS_GET_CLASSES: u16 = 0x4005;
    pub const CUPS_ADD_MODIFY_CLASS: u16 = 0x4006;
    pub const CUPS_DELETE_CLASS: u16 = 0x4007;
    pub const CUPS_ACCEPT_JOBS: u16 = 0x4008;
    pub const CUPS_REJECT_JOBS: u16 = 0x4009;
    pub const CUPS_SET_DEFAULT: u16 = 0x400a;
    pub const CUPS_GET_DEVICES: u16 = 0x400b;
    pub const CUPS_GET_PPDS: u16 = 0x400c;
    pub const CUPS_MOVE_JOB: u16 = 0x400d;
    pub const CUPS_AUTHENTICATE_JOB: u16 = 0x400e;
    pub const CUPS_GET_PPD: u16 = 0x400f;
    pub const CUPS_GET_DOCUMENT: u16 = 0x4027;
    pub const CUPS_CREATE_LOCAL_PRINTER: u16 = 0x4028;

    /// Human-readable operation name, mirroring `ippOpString()`.
    #[allow(clippy::too_many_lines)]
    #[must_use]
    pub fn name(op: u16) -> &'static str {
        match op {
            PRINT_JOB => "Print-Job",
            PRINT_URI => "Print-URI",
            VALIDATE_JOB => "Validate-Job",
            CREATE_JOB => "Create-Job",
            SEND_DOCUMENT => "Send-Document",
            SEND_URI => "Send-URI",
            CANCEL_JOB => "Cancel-Job",
            GET_JOB_ATTRIBUTES => "Get-Job-Attributes",
            GET_JOBS => "Get-Jobs",
            GET_PRINTER_ATTRIBUTES => "Get-Printer-Attributes",
            HOLD_JOB => "Hold-Job",
            RELEASE_JOB => "Release-Job",
            RESTART_JOB => "Restart-Job",
            PAUSE_PRINTER => "Pause-Printer",
            RESUME_PRINTER => "Resume-Printer",
            PURGE_JOBS => "Purge-Jobs",
            SET_PRINTER_ATTRIBUTES => "Set-Printer-Attributes",
            SET_JOB_ATTRIBUTES => "Set-Job-Attributes",
            GET_PRINTER_SUPPORTED_VALUES => "Get-Printer-Supported-Values",
            CREATE_PRINTER_SUBSCRIPTIONS => "Create-Printer-Subscriptions",
            CREATE_JOB_SUBSCRIPTIONS => "Create-Job-Subscriptions",
            GET_SUBSCRIPTION_ATTRIBUTES => "Get-Subscription-Attributes",
            GET_SUBSCRIPTIONS => "Get-Subscriptions",
            RENEW_SUBSCRIPTION => "Renew-Subscription",
            CANCEL_SUBSCRIPTION => "Cancel-Subscription",
            GET_NOTIFICATIONS => "Get-Notifications",
            SEND_NOTIFICATIONS => "(Send-Notifications)",
            GET_RESOURCE_ATTRIBUTES => "Get-Resource-Attributes",
            GET_RESOURCE_DATA => "(Get-Resource-Data)",
            GET_RESOURCES => "Get-Resources",
            GET_PRINT_SUPPORT_FILES => "(Get-Printer-Support-Files)",
            ENABLE_PRINTER => "Enable-Printer",
            DISABLE_PRINTER => "Disable-Printer",
            PAUSE_PRINTER_AFTER_CURRENT_JOB => "Pause-Printer-After-Current-Job",
            HOLD_NEW_JOBS => "Hold-New-Jobs",
            RELEASE_HELD_NEW_JOBS => "Release-Held-New-Jobs",
            DEACTIVATE_PRINTER => "Deactivate-Printer",
            ACTIVATE_PRINTER => "Activate-Printer",
            RESTART_PRINTER => "Restart-Printer",
            SHUTDOWN_PRINTER => "Shutdown-Printer",
            STARTUP_PRINTER => "Startup-Printer",
            REPROCESS_JOB => "Reprocess-Job",
            CANCEL_CURRENT_JOB => "Cancel-Current-Job",
            SUSPEND_CURRENT_JOB => "Suspend-Current-Job",
            RESUME_JOB => "Resume-Job",
            PROMOTE_JOB => "Promote-Job",
            SCHEDULE_JOB_AFTER => "Schedule-Job-After",
            CANCEL_DOCUMENT => "Cancel-Document",
            GET_DOCUMENT_ATTRIBUTES => "Get-Document-Attributes",
            GET_DOCUMENTS => "Get-Documents",
            DELETE_DOCUMENT => "Delete-Document",
            SET_DOCUMENT_ATTRIBUTES => "Set-Document-Attributes",
            CANCEL_JOBS => "Cancel-Jobs",
            CANCEL_MY_JOBS => "Cancel-My-Jobs",
            RESUBMIT_JOB => "Resubmit-Job",
            CLOSE_JOB => "Close-Job",
            IDENTIFY_PRINTER => "Identify-Printer",
            VALIDATE_DOCUMENT => "Validate-Document",
            ADD_DOCUMENT_IMAGES => "Add-Document-Images",
            ACKNOWLEDGE_DOCUMENT => "Acknowledge-Document",
            ACKNOWLEDGE_IDENTIFY_PRINTER => "Acknowledge-Identify-Printer",
            ACKNOWLEDGE_JOB => "Acknowledge-Job",
            FETCH_DOCUMENT => "Fetch-Document",
            FETCH_JOB => "Fetch-Job",
            GET_OUTPUT_DEVICE_ATTRIBUTES => "Get-Output-Device-Attributes",
            UPDATE_ACTIVE_JOBS => "Update-Active-Jobs",
            DEREGISTER_OUTPUT_DEVICE => "Deregister-Output-Device",
            UPDATE_DOCUMENT_STATUS => "Update-Document-Status",
            UPDATE_JOB_STATUS => "Update-Job-Status",
            UPDATE_OUTPUT_DEVICE_ATTRIBUTES => "Update-Output-Device-Attributes",
            GET_NEXT_DOCUMENT_DATA => "Get-Next-Document-Data",
            ALLOCATE_PRINTER_RESOURCES => "Allocate-Printer-Resources",
            CREATE_PRINTER => "Create-Printer",
            DEALLOCATE_PRINTER_RESOURCES => "Deallocate-Printer-Resources",
            DELETE_PRINTER => "Delete-Printer",
            GET_PRINTERS => "Get-Printers",
            SHUTDOWN_ONE_PRINTER => "Shutdown-One-Printer",
            STARTUP_ONE_PRINTER => "Startup-One-Printer",
            CANCEL_RESOURCE => "Cancel-Resource",
            CREATE_RESOURCE => "Create-Resource",
            INSTALL_RESOURCE => "Install-Resource",
            SEND_RESOURCE_DATA => "Send-Resource-Data",
            SET_RESOURCE_ATTRIBUTES => "Set-Resource-Attributes",
            CREATE_RESOURCE_SUBSCRIPTIONS => "Create-Resource-Subscriptions",
            CREATE_SYSTEM_SUBSCRIPTIONS => "Create-System-Subscriptions",
            DISABLE_ALL_PRINTERS => "Disable-All-Printers",
            ENABLE_ALL_PRINTERS => "Enable-All-Printers",
            GET_SYSTEM_ATTRIBUTES => "Get-System-Attributes",
            GET_SYSTEM_SUPPORTED_VALUES => "Get-System-Supported-Values",
            PAUSE_ALL_PRINTERS => "Pause-All-Printers",
            PAUSE_ALL_PRINTERS_AFTER_CURRENT_JOB => "Pause-All-Printers-After-Current-Job",
            REGISTER_OUTPUT_DEVICE => "Register-Output-Device",
            RESTART_SYSTEM => "Restart-System",
            RESUME_ALL_PRINTERS => "Resume-All-Printers",
            SET_SYSTEM_ATTRIBUTES => "Set-System-Attributes",
            SHUTDOWN_ALL_PRINTERS => "Shutdown-All-Printers",
            STARTUP_ALL_PRINTERS => "Startup-All-Printers",
            CUPS_GET_DEFAULT => "CUPS-Get-Default",
            CUPS_GET_PRINTERS => "CUPS-Get-Printers",
            CUPS_ADD_MODIFY_PRINTER => "CUPS-Add-Modify-Printer",
            CUPS_DELETE_PRINTER => "CUPS-Delete-Printer",
            CUPS_GET_CLASSES => "CUPS-Get-Classes",
            CUPS_ADD_MODIFY_CLASS => "CUPS-Add-Modify-Class",
            CUPS_DELETE_CLASS => "CUPS-Delete-Class",
            CUPS_ACCEPT_JOBS => "CUPS-Accept-Jobs",
            CUPS_REJECT_JOBS => "CUPS-Reject-Jobs",
            CUPS_SET_DEFAULT => "CUPS-Set-Default",
            CUPS_GET_DEVICES => "CUPS-Get-Devices",
            CUPS_GET_PPDS => "CUPS-Get-PPDs",
            CUPS_MOVE_JOB => "CUPS-Move-Job",
            CUPS_AUTHENTICATE_JOB => "CUPS-Authenticate-Job",
            CUPS_GET_PPD => "CUPS-Get-PPD",
            CUPS_GET_DOCUMENT => "CUPS-Get-Document",
            CUPS_CREATE_LOCAL_PRINTER => "CUPS-Create-Local-Printer",
            _ => "(unknown-op)",
        }
    }

    /// Operation id for a name — mirrors `ippOpValue()`
    /// (case-insensitive; `0x…` hex and `windows-ext` accepted;
    /// `Create-Job-Subscription` legacy alias).
    #[must_use]
    #[allow(clippy::too_many_lines)] // a flat op-name lookup table, not logic
    pub fn value(name: &str) -> Option<u16> {
        // Linear scan over every named op (same tables `name()` uses).
        const TABLE: &[(u16, &str)] = &[
            (PRINT_JOB, "Print-Job"),
            (PRINT_URI, "Print-URI"),
            (VALIDATE_JOB, "Validate-Job"),
            (CREATE_JOB, "Create-Job"),
            (SEND_DOCUMENT, "Send-Document"),
            (SEND_URI, "Send-URI"),
            (CANCEL_JOB, "Cancel-Job"),
            (GET_JOB_ATTRIBUTES, "Get-Job-Attributes"),
            (GET_JOBS, "Get-Jobs"),
            (GET_PRINTER_ATTRIBUTES, "Get-Printer-Attributes"),
            (HOLD_JOB, "Hold-Job"),
            (RELEASE_JOB, "Release-Job"),
            (RESTART_JOB, "Restart-Job"),
            (PAUSE_PRINTER, "Pause-Printer"),
            (RESUME_PRINTER, "Resume-Printer"),
            (PURGE_JOBS, "Purge-Jobs"),
            (SET_PRINTER_ATTRIBUTES, "Set-Printer-Attributes"),
            (SET_JOB_ATTRIBUTES, "Set-Job-Attributes"),
            (GET_PRINTER_SUPPORTED_VALUES, "Get-Printer-Supported-Values"),
            (CREATE_PRINTER_SUBSCRIPTIONS, "Create-Printer-Subscriptions"),
            (CREATE_JOB_SUBSCRIPTIONS, "Create-Job-Subscriptions"),
            (GET_SUBSCRIPTION_ATTRIBUTES, "Get-Subscription-Attributes"),
            (GET_SUBSCRIPTIONS, "Get-Subscriptions"),
            (RENEW_SUBSCRIPTION, "Renew-Subscription"),
            (CANCEL_SUBSCRIPTION, "Cancel-Subscription"),
            (GET_NOTIFICATIONS, "Get-Notifications"),
            (SEND_NOTIFICATIONS, "Send-Notifications"),
            (GET_RESOURCE_ATTRIBUTES, "Get-Resource-Attributes"),
            (GET_RESOURCE_DATA, "Get-Resource-Data"),
            (GET_RESOURCES, "Get-Resources"),
            (GET_PRINT_SUPPORT_FILES, "Get-Printer-Support-Files"),
            (ENABLE_PRINTER, "Enable-Printer"),
            (DISABLE_PRINTER, "Disable-Printer"),
            (
                PAUSE_PRINTER_AFTER_CURRENT_JOB,
                "Pause-Printer-After-Current-Job",
            ),
            (HOLD_NEW_JOBS, "Hold-New-Jobs"),
            (RELEASE_HELD_NEW_JOBS, "Release-Held-New-Jobs"),
            (DEACTIVATE_PRINTER, "Deactivate-Printer"),
            (ACTIVATE_PRINTER, "Activate-Printer"),
            (RESTART_PRINTER, "Restart-Printer"),
            (SHUTDOWN_PRINTER, "Shutdown-Printer"),
            (STARTUP_PRINTER, "Startup-Printer"),
            (REPROCESS_JOB, "Reprocess-Job"),
            (CANCEL_CURRENT_JOB, "Cancel-Current-Job"),
            (SUSPEND_CURRENT_JOB, "Suspend-Current-Job"),
            (RESUME_JOB, "Resume-Job"),
            (PROMOTE_JOB, "Promote-Job"),
            (SCHEDULE_JOB_AFTER, "Schedule-Job-After"),
            (CANCEL_DOCUMENT, "Cancel-Document"),
            (GET_DOCUMENT_ATTRIBUTES, "Get-Document-Attributes"),
            (GET_DOCUMENTS, "Get-Documents"),
            (DELETE_DOCUMENT, "Delete-Document"),
            (SET_DOCUMENT_ATTRIBUTES, "Set-Document-Attributes"),
            (CANCEL_JOBS, "Cancel-Jobs"),
            (CANCEL_MY_JOBS, "Cancel-My-Jobs"),
            (RESUBMIT_JOB, "Resubmit-Job"),
            (CLOSE_JOB, "Close-Job"),
            (IDENTIFY_PRINTER, "Identify-Printer"),
            (VALIDATE_DOCUMENT, "Validate-Document"),
            (ADD_DOCUMENT_IMAGES, "Add-Document-Images"),
            (ACKNOWLEDGE_DOCUMENT, "Acknowledge-Document"),
            (ACKNOWLEDGE_IDENTIFY_PRINTER, "Acknowledge-Identify-Printer"),
            (ACKNOWLEDGE_JOB, "Acknowledge-Job"),
            (FETCH_DOCUMENT, "Fetch-Document"),
            (FETCH_JOB, "Fetch-Job"),
            (GET_OUTPUT_DEVICE_ATTRIBUTES, "Get-Output-Device-Attributes"),
            (UPDATE_ACTIVE_JOBS, "Update-Active-Jobs"),
            (DEREGISTER_OUTPUT_DEVICE, "Deregister-Output-Device"),
            (UPDATE_DOCUMENT_STATUS, "Update-Document-Status"),
            (UPDATE_JOB_STATUS, "Update-Job-Status"),
            (
                UPDATE_OUTPUT_DEVICE_ATTRIBUTES,
                "Update-Output-Device-Attributes",
            ),
            (GET_NEXT_DOCUMENT_DATA, "Get-Next-Document-Data"),
            (ALLOCATE_PRINTER_RESOURCES, "Allocate-Printer-Resources"),
            (CREATE_PRINTER, "Create-Printer"),
            (DEALLOCATE_PRINTER_RESOURCES, "Deallocate-Printer-Resources"),
            (DELETE_PRINTER, "Delete-Printer"),
            (GET_PRINTERS, "Get-Printers"),
            (SHUTDOWN_ONE_PRINTER, "Shutdown-One-Printer"),
            (STARTUP_ONE_PRINTER, "Startup-One-Printer"),
            (CANCEL_RESOURCE, "Cancel-Resource"),
            (CREATE_RESOURCE, "Create-Resource"),
            (INSTALL_RESOURCE, "Install-Resource"),
            (SEND_RESOURCE_DATA, "Send-Resource-Data"),
            (SET_RESOURCE_ATTRIBUTES, "Set-Resource-Attributes"),
            (
                CREATE_RESOURCE_SUBSCRIPTIONS,
                "Create-Resource-Subscriptions",
            ),
            (CREATE_SYSTEM_SUBSCRIPTIONS, "Create-System-Subscriptions"),
            (DISABLE_ALL_PRINTERS, "Disable-All-Printers"),
            (ENABLE_ALL_PRINTERS, "Enable-All-Printers"),
            (GET_SYSTEM_ATTRIBUTES, "Get-System-Attributes"),
            (GET_SYSTEM_SUPPORTED_VALUES, "Get-System-Supported-Values"),
            (PAUSE_ALL_PRINTERS, "Pause-All-Printers"),
            (
                PAUSE_ALL_PRINTERS_AFTER_CURRENT_JOB,
                "Pause-All-Printers-After-Current-Job",
            ),
            (REGISTER_OUTPUT_DEVICE, "Register-Output-Device"),
            (RESTART_SYSTEM, "Restart-System"),
            (RESUME_ALL_PRINTERS, "Resume-All-Printers"),
            (SET_SYSTEM_ATTRIBUTES, "Set-System-Attributes"),
            (SHUTDOWN_ALL_PRINTERS, "Shutdown-All-Printers"),
            (STARTUP_ALL_PRINTERS, "Startup-All-Printers"),
            (CUPS_GET_DEFAULT, "CUPS-Get-Default"),
            (CUPS_GET_PRINTERS, "CUPS-Get-Printers"),
            (CUPS_ADD_MODIFY_PRINTER, "CUPS-Add-Modify-Printer"),
            (CUPS_DELETE_PRINTER, "CUPS-Delete-Printer"),
            (CUPS_GET_CLASSES, "CUPS-Get-Classes"),
            (CUPS_ADD_MODIFY_CLASS, "CUPS-Add-Modify-Class"),
            (CUPS_DELETE_CLASS, "CUPS-Delete-Class"),
            (CUPS_ACCEPT_JOBS, "CUPS-Accept-Jobs"),
            (CUPS_REJECT_JOBS, "CUPS-Reject-Jobs"),
            (CUPS_SET_DEFAULT, "CUPS-Set-Default"),
            (CUPS_GET_DEVICES, "CUPS-Get-Devices"),
            (CUPS_GET_PPDS, "CUPS-Get-PPDs"),
            (CUPS_MOVE_JOB, "CUPS-Move-Job"),
            (CUPS_AUTHENTICATE_JOB, "CUPS-Authenticate-Job"),
            (CUPS_GET_PPD, "CUPS-Get-PPD"),
            (CUPS_GET_DOCUMENT, "CUPS-Get-Document"),
            (CUPS_CREATE_LOCAL_PRINTER, "CUPS-Create-Local-Printer"),
        ];
        if let Some(hex) = name.strip_prefix("0x").or_else(|| name.strip_prefix("0X")) {
            if !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return u16::from_str_radix(hex, 16).ok();
            }
            return None;
        }
        for (op, n) in TABLE {
            if n.eq_ignore_ascii_case(name) {
                return Some(*op);
            }
        }
        if name.eq_ignore_ascii_case("windows-ext") {
            return Some(PRIVATE);
        }
        if name.eq_ignore_ascii_case("Create-Job-Subscription") {
            return Some(CREATE_JOB_SUBSCRIPTIONS);
        }
        if name.eq_ignore_ascii_case("Get-Print-Support-Files") {
            return Some(GET_PRINT_SUPPORT_FILES);
        }
        None
    }
}

pub mod status {
    pub const OK: u16 = 0x0000;
    pub const OK_IGNORED_OR_SUBSTITUTED: u16 = 0x0001;
    pub const OK_CONFLICTING: u16 = 0x0002;
    pub const OK_IGNORED_SUBSCRIPTIONS: u16 = 0x0003;
    pub const OK_IGNORED_NOTIFICATIONS: u16 = 0x0004;
    pub const OK_TOO_MANY_EVENTS: u16 = 0x0005;
    pub const OK_BUT_CANCEL_SUBSCRIPTION: u16 = 0x0006;
    pub const OK_EVENTS_COMPLETE: u16 = 0x0007;
    pub const REDIRECTION_OTHER_SITE: u16 = 0x0200;
    pub const CUPS_SEE_OTHER: u16 = 0x0280;
    pub const ERROR_BAD_REQUEST: u16 = 0x0400;
    pub const ERROR_FORBIDDEN: u16 = 0x0401;
    pub const ERROR_NOT_AUTHENTICATED: u16 = 0x0402;
    pub const ERROR_NOT_AUTHORIZED: u16 = 0x0403;
    pub const ERROR_NOT_POSSIBLE: u16 = 0x0404;
    pub const ERROR_TIMEOUT: u16 = 0x0405;
    pub const ERROR_NOT_FOUND: u16 = 0x0406;
    pub const ERROR_GONE: u16 = 0x0407;
    pub const ERROR_REQUEST_ENTITY: u16 = 0x0408;
    pub const ERROR_REQUEST_VALUE: u16 = 0x0409;
    pub const ERROR_DOCUMENT_FORMAT_NOT_SUPPORTED: u16 = 0x040a;
    pub const ERROR_ATTRIBUTES_OR_VALUES: u16 = 0x040b;
    pub const ERROR_URI_SCHEME: u16 = 0x040c;
    pub const ERROR_CHARSET: u16 = 0x040d;
    pub const ERROR_CONFLICTING: u16 = 0x040e;
    pub const ERROR_COMPRESSION_NOT_SUPPORTED: u16 = 0x040f;
    pub const ERROR_COMPRESSION_ERROR: u16 = 0x0410;
    pub const ERROR_DOCUMENT_FORMAT_ERROR: u16 = 0x0411;
    pub const ERROR_DOCUMENT_ACCESS: u16 = 0x0412;
    pub const ERROR_ATTRIBUTES_NOT_SETTABLE: u16 = 0x0413;
    pub const ERROR_IGNORED_ALL_SUBSCRIPTIONS: u16 = 0x0414;
    pub const ERROR_TOO_MANY_SUBSCRIPTIONS: u16 = 0x0415;
    pub const ERROR_IGNORED_ALL_NOTIFICATIONS: u16 = 0x0416;
    pub const ERROR_PRINT_SUPPORT_FILE_NOT_FOUND: u16 = 0x0417;
    pub const ERROR_DOCUMENT_PASSWORD: u16 = 0x0418;
    pub const ERROR_DOCUMENT_PERMISSION: u16 = 0x0419;
    pub const ERROR_DOCUMENT_SECURITY: u16 = 0x041a;
    pub const ERROR_DOCUMENT_UNPRINTABLE: u16 = 0x041b;
    pub const ERROR_ACCOUNT_INFO_NEEDED: u16 = 0x041c;
    pub const ERROR_ACCOUNT_CLOSED: u16 = 0x041d;
    pub const ERROR_ACCOUNT_LIMIT_REACHED: u16 = 0x041e;
    pub const ERROR_ACCOUNT_AUTHORIZATION_FAILED: u16 = 0x041f;
    pub const ERROR_NOT_FETCHABLE: u16 = 0x0420;
    pub const ERROR_CUPS_ACCOUNT_INFO_NEEDED: u16 = 0x049c;
    pub const ERROR_CUPS_ACCOUNT_CLOSED: u16 = 0x049d;
    pub const ERROR_CUPS_ACCOUNT_LIMIT_REACHED: u16 = 0x049e;
    pub const ERROR_CUPS_ACCOUNT_AUTHORIZATION_FAILED: u16 = 0x049f;
    pub const ERROR_INTERNAL: u16 = 0x0500;
    pub const ERROR_OPERATION_NOT_SUPPORTED: u16 = 0x0501;
    pub const ERROR_SERVICE_UNAVAILABLE: u16 = 0x0502;
    pub const ERROR_VERSION_NOT_SUPPORTED: u16 = 0x0503;
    pub const ERROR_DEVICE: u16 = 0x0504;
    pub const ERROR_TEMPORARY: u16 = 0x0505;
    pub const ERROR_NOT_ACCEPTING_JOBS: u16 = 0x0506;
    pub const ERROR_BUSY: u16 = 0x0507;
    pub const ERROR_JOB_CANCELED: u16 = 0x0508;
    pub const ERROR_MULTIPLE_JOBS_NOT_SUPPORTED: u16 = 0x0509;
    pub const ERROR_PRINTER_IS_DEACTIVATED: u16 = 0x050a;
    pub const ERROR_TOO_MANY_JOBS: u16 = 0x050b;
    pub const ERROR_TOO_MANY_DOCUMENTS: u16 = 0x050c;
    pub const ERROR_CUPS_AUTHENTICATION_CANCELED: u16 = 0x1000;
    pub const ERROR_CUPS_PKI: u16 = 0x1001;
    pub const ERROR_CUPS_UPGRADE_REQUIRED: u16 = 0x1002;
    pub const ERROR_CUPS_OAUTH: u16 = 0x1003;

    /// Human-readable status name, mirroring `ippErrorString()`.
    #[must_use]
    pub fn name(code: u16) -> &'static str {
        match code {
            OK => "successful-ok",
            OK_IGNORED_OR_SUBSTITUTED => "successful-ok-ignored-or-substituted-attributes",
            OK_CONFLICTING => "successful-ok-conflicting-attributes",
            OK_IGNORED_SUBSCRIPTIONS => "successful-ok-ignored-subscriptions",
            OK_IGNORED_NOTIFICATIONS => "successful-ok-ignored-notifications",
            OK_TOO_MANY_EVENTS => "successful-ok-too-many-events",
            OK_BUT_CANCEL_SUBSCRIPTION => "successful-ok-but-cancel-subscription",
            OK_EVENTS_COMPLETE => "successful-ok-events-complete",
            REDIRECTION_OTHER_SITE => "redirection-other-site",
            CUPS_SEE_OTHER => "cups-see-other",
            ERROR_BAD_REQUEST => "client-error-bad-request",
            ERROR_FORBIDDEN => "client-error-forbidden",
            ERROR_NOT_AUTHENTICATED => "client-error-not-authenticated",
            ERROR_NOT_AUTHORIZED => "client-error-not-authorized",
            ERROR_NOT_POSSIBLE => "client-error-not-possible",
            ERROR_TIMEOUT => "client-error-timeout",
            ERROR_NOT_FOUND => "client-error-not-found",
            ERROR_GONE => "client-error-gone",
            ERROR_REQUEST_ENTITY => "client-error-request-entity-too-large",
            ERROR_REQUEST_VALUE => "client-error-request-value-too-long",
            ERROR_DOCUMENT_FORMAT_NOT_SUPPORTED => "client-error-document-format-not-supported",
            ERROR_ATTRIBUTES_OR_VALUES => "client-error-attributes-or-values-not-supported",
            ERROR_URI_SCHEME => "client-error-uri-scheme-not-supported",
            ERROR_CHARSET => "client-error-charset-not-supported",
            ERROR_CONFLICTING => "client-error-conflicting-attributes",
            ERROR_COMPRESSION_NOT_SUPPORTED => "client-error-compression-not-supported",
            ERROR_COMPRESSION_ERROR => "client-error-compression-error",
            ERROR_DOCUMENT_FORMAT_ERROR => "client-error-document-format-error",
            ERROR_DOCUMENT_ACCESS => "client-error-document-access-error",
            ERROR_ATTRIBUTES_NOT_SETTABLE => "client-error-attributes-not-settable",
            ERROR_IGNORED_ALL_SUBSCRIPTIONS => "client-error-ignored-all-subscriptions",
            ERROR_TOO_MANY_SUBSCRIPTIONS => "client-error-too-many-subscriptions",
            ERROR_IGNORED_ALL_NOTIFICATIONS => "client-error-ignored-all-notifications",
            ERROR_PRINT_SUPPORT_FILE_NOT_FOUND => "client-error-print-support-file-not-found",
            ERROR_DOCUMENT_PASSWORD => "client-error-document-password-error",
            ERROR_DOCUMENT_PERMISSION => "client-error-document-permission-error",
            ERROR_DOCUMENT_SECURITY => "client-error-document-security-error",
            ERROR_DOCUMENT_UNPRINTABLE => "client-error-document-unprintable-error",
            ERROR_ACCOUNT_INFO_NEEDED => "client-error-account-info-needed",
            ERROR_ACCOUNT_CLOSED => "client-error-account-closed",
            ERROR_ACCOUNT_LIMIT_REACHED => "client-error-account-limit-reached",
            ERROR_ACCOUNT_AUTHORIZATION_FAILED => "client-error-account-authorization-failed",
            ERROR_NOT_FETCHABLE => "client-error-not-fetchable",
            ERROR_CUPS_ACCOUNT_INFO_NEEDED => "cups-error-account-info-needed",
            ERROR_CUPS_ACCOUNT_CLOSED => "cups-error-account-closed",
            ERROR_CUPS_ACCOUNT_LIMIT_REACHED => "cups-error-account-limit-reached",
            ERROR_CUPS_ACCOUNT_AUTHORIZATION_FAILED => "cups-error-account-authorization-failed",
            ERROR_INTERNAL => "server-error-internal-error",
            ERROR_OPERATION_NOT_SUPPORTED => "server-error-operation-not-supported",
            ERROR_SERVICE_UNAVAILABLE => "server-error-service-unavailable",
            ERROR_VERSION_NOT_SUPPORTED => "server-error-version-not-supported",
            ERROR_DEVICE => "server-error-device-error",
            ERROR_TEMPORARY => "server-error-temporary-error",
            ERROR_NOT_ACCEPTING_JOBS => "server-error-not-accepting-jobs",
            ERROR_BUSY => "server-error-busy",
            ERROR_JOB_CANCELED => "server-error-job-canceled",
            ERROR_MULTIPLE_JOBS_NOT_SUPPORTED => "server-error-multiple-jobs-not-supported",
            ERROR_PRINTER_IS_DEACTIVATED => "server-error-printer-is-deactivated",
            ERROR_TOO_MANY_JOBS => "server-error-too-many-jobs",
            ERROR_TOO_MANY_DOCUMENTS => "server-error-too-many-documents",
            ERROR_CUPS_AUTHENTICATION_CANCELED => "cups-authentication-canceled",
            ERROR_CUPS_PKI => "cups-pki-error",
            ERROR_CUPS_UPGRADE_REQUIRED => "cups-upgrade-required",
            ERROR_CUPS_OAUTH => "cups-oauth",
            _ => "(unknown-status)",
        }
    }
}

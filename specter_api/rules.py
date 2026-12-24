from __future__ import annotations

import re
from dataclasses import dataclass

from specter_api.scanning import ESCAPED_WORD

MEDIUM_THRESHOLD = 30
HIGH_THRESHOLD = 60
MAX_SCORE = 100

URL_POINTS = 3
URL_CAP = 9
PUBLIC_IP_POINTS = 5
PUBLIC_IP_CAP = 10
IP_HOST_URL_POINTS = 10
EXECUTABLE_URL_POINTS = 6
HIGH_ENTROPY_POINTS = 10
HIGH_ENTROPY_THRESHOLD = 7.2
MIN_ENTROPY_BYTES = 1024

ATTACK_TECHNIQUES = {
    "T1003.001": "LSASS Memory",
    "T1027.010": "Command Obfuscation",
    "T1036.007": "Double File Extension",
    "T1036.008": "Masquerade File Type",
    "T1047": "Windows Management Instrumentation",
    "T1053.005": "Scheduled Task",
    "T1055": "Process Injection",
    "T1055.012": "Process Hollowing",
    "T1056.001": "Keylogging",
    "T1059.001": "PowerShell",
    "T1059.003": "Windows Command Shell",
    "T1059.004": "Unix Shell",
    "T1059.005": "Visual Basic",
    "T1059.007": "JavaScript",
    "T1105": "Ingress Tool Transfer",
    "T1140": "Deobfuscate/Decode Files or Information",
    "T1197": "BITS Jobs",
    "T1218.005": "Mshta",
    "T1218.010": "Regsvr32",
    "T1218.011": "Rundll32",
    "T1490": "Inhibit System Recovery",
    "T1505.003": "Web Shell",
    "T1547.001": "Registry Run Keys / Startup Folder",
    "T1564.003": "Hidden Window",
    "T1620": "Reflective Code Loading",
    "T1685": "Disable or Modify Tools",
    "T1685.005": "Clear Windows Event Logs",
}


@dataclass(frozen=True)
class Rule:
    id: str
    description: str
    points: int
    anchors: tuple[bytes, ...]
    pattern: re.Pattern[bytes]
    reach: int = 512
    techniques: tuple[str, ...] = ()
    executable_points: int | None = None
    only_in: frozenset[str] = frozenset()

    def applies_to(self, file_type: str, family: str) -> bool:
        return not self.only_in or file_type in self.only_in or family in self.only_in

    def points_for(self, family: str) -> int:
        if family == "executable" and self.executable_points is not None:
            return self.executable_points
        return self.points


@dataclass(frozen=True)
class Combination:
    id: str
    description: str
    points: int
    needs: tuple[frozenset[str], ...]
    techniques: tuple[str, ...] = ()
    families: frozenset[str] = frozenset()


def _rule(
    rule_id: str,
    points: int,
    description: str,
    anchors: tuple[bytes, ...],
    pattern: bytes,
    reach: int = 512,
    techniques: tuple[str, ...] = (),
    executable_points: int | None = None,
    only_in: frozenset[str] = frozenset(),
) -> Rule:
    return Rule(
        rule_id, description, points, anchors, re.compile(pattern), reach, techniques, executable_points, only_in
    )


def _prefixes(word: str, shortest: int) -> bytes:
    options = sorted((word[:size] for size in range(shortest, len(word) + 1)), key=len, reverse=True)
    return b"(?:" + "|".join(options).encode() + b")"


PDF_LIKE = frozenset({"pdf", "binary"})
CARRIERS = frozenset({"document", "image", "shortcut", "script", "text", "markup"})
POWERSHELL = (b"powershell", b"pwsh")
GAP = rb"[\s\x00]{1,20}"
COMMAND_START = (
    rb"(?:[-/][a-z]|iex\b|&\s|\$|\(new-|\[system|\[net|\[convert|invoke-|start-|set-|add-|get-|import-|\.\\|[a-z]:\\)"
)

RULES = (
    _rule(
        "powershell_mention",
        0,
        "Names PowerShell",
        POWERSHELL,
        rb"(?:powershell|pwsh)\.exe(?![a-z0-9_])|(?<![a-z0-9_])(?:powershell|pwsh)(?![a-z0-9_])",
    ),
    _rule(
        "powershell_program",
        3,
        "Carries the PowerShell executable name",
        POWERSHELL,
        rb"(?:powershell|pwsh)\.exe(?![a-z0-9_])|(?<=[\"'\x00])(?:powershell|pwsh)(?=[\"'\x00])",
        techniques=("T1059.001",),
    ),
    _rule(
        "powershell_invocation",
        3,
        "Runs PowerShell with arguments",
        POWERSHELL,
        rb"(?:(?:powershell|pwsh)\.exe|(?<![a-z0-9_])(?:powershell|pwsh))[\"']?\s{1,20}[\"']?" + COMMAND_START,
        techniques=("T1059.001",),
    ),
    _rule("cmd_mention", 1, "Names the Windows command interpreter", (b"cmd.exe",), rb"cmd\.exe"),
    _rule(
        "cmd_invocation",
        3,
        "Runs a command through cmd /c or /k",
        (b"cmd",),
        rb"(?<![a-z0-9_])cmd(?:\.exe)?[\"']?\s{1,20}(?:/[a-z](?::[a-z]{1,3})?\s{1,20}){0,4}/[ckr](?![a-z0-9])",
        techniques=("T1059.003",),
    ),
    _rule(
        "encoded_command",
        30,
        "PowerShell encoded-command flag",
        POWERSHELL,
        rb"[-/](?:"
        + _prefixes("encodedcommand", 3)
        + GAP
        + rb"[\"']?(?:[a-z0-9+/]{8,}={0,2}(?![\w.\\:-])|[$%(])|(?:ec?|en)"
        + GAP
        + rb"[\"']?[a-z0-9+/]{16,}={0,2}(?![\w.\\:-]))",
        techniques=("T1059.001", "T1027.010"),
        executable_points=15,
    ),
    _rule(
        "hidden_window",
        12,
        "PowerShell hidden-window flag",
        (*POWERSHELL, b"start-process", b"saps "),
        rb"[-/]" + _prefixes("windowstyle", 1) + GAP + rb"[\"']?(?:" + _prefixes("hidden", 1) + rb"|1)(?![a-z0-9])",
        techniques=("T1564.003",),
    ),
    _rule(
        "escaped_characters",
        10,
        "Words split with caret or backtick escapes",
        (b"^", b"`"),
        ESCAPED_WORD,
        techniques=("T1027.010",),
    ),
    _rule(
        "policy_bypass",
        5,
        "PowerShell execution-policy bypass",
        (b"bypass", b"unrestricted"),
        rb"[-/](?:" + _prefixes("executionpolicy", 2) + rb"|ep)" + GAP + rb"[\"']?(?:bypass|unrestricted)\b",
        techniques=("T1059.001",),
    ),
    _rule(
        "dynamic_execution",
        8,
        "Evaluates text as PowerShell code",
        (b"iex", b"invoke-expression", b"[scriptblock]", b".invokescript"),
        rb"(?<![\w.-])(?:iex\s{0,20}[($\"'&\[]|iex\s{1,20}(?:new-|-c|\w{1,20}-)|invoke-expression\b)|\|\s{0,20}(?:iex|invoke-expression)\b"
        rb"|\[scriptblock\]::create|\.invokescript\(",
        techniques=("T1059.001",),
        executable_points=3,
    ),
    _rule(
        "powershell_download",
        8,
        "PowerShell or .NET download call",
        (
            b"downloadstring",
            b"downloadfile",
            b"downloaddata",
            b"openread",
            b"invoke-webrequest",
            b"invoke-restmethod",
            b"start-bitstransfer",
            b"iwr",
            b"irm",
            b"net.webclient",
        ),
        rb"(?<![\w-])(?:downloadstring|downloadfile|downloaddata|openread)(?:async|taskasync)?[\"']?\s{0,8}\(|(?<![\w-])(?:invoke-webrequest|invoke-restmethod|start-bitstransfer|iwr\s|irm\s)"
        rb"|new-object\s{1,20}(?:-t[a-z]{0,10}\s{1,20})?[\"'(]{0,2}(?:system\.)?net\.webclient|\[(?:system\.)?net\.webclient\]",
        techniques=("T1105",),
        executable_points=2,
    ),
    _rule(
        "script_http_client",
        5,
        "Script HTTP object",
        (b"xmlhttp", b"winhttprequest"),
        rb"(?:msxml2\.(?:server)?xmlhttp|microsoft\.xmlhttp|winhttp\.winhttprequest)",
        executable_points=1,
    ),
    _rule(
        "api_download",
        4,
        "Windows URL-to-file download API",
        (b"urldownloadto",),
        rb"urldownloadto(?:cache)?file",
        techniques=("T1105",),
    ),
    _rule(
        "tool_download",
        25,
        "Built-in Windows tool used as a downloader",
        (b"urlcache", b"verifyctl", b"bitsadmin"),
        rb"[-/]urlcache\b|[-/]verifyctl\b|bitsadmin(?:\.exe)?[\"']?\s{1,20}/(?:transfer|addfile|create)",
        techniques=("T1105",),
    ),
    _rule(
        "bits_job",
        0,
        "Creates a BITS job",
        (b"bitsadmin", b"start-bitstransfer"),
        rb"bitsadmin(?:\.exe)?[\"']?\s{1,20}/(?:transfer|addfile|create)|(?<![\w-])start-bitstransfer\b",
        techniques=("T1197",),
    ),
    _rule(
        "unix_download",
        4,
        "curl or wget with a URL",
        (b"curl", b"wget"),
        rb"(?<![\w-])(?:curl|wget)(?:\.exe)?\s[^\n|;&]{0,120}?(?:https?|ftp)://",
        techniques=("T1105",),
        executable_points=1,
    ),
    _rule(
        "pipe_to_shell",
        12,
        "Pipes text into a shell",
        (b"curl", b"wget", b"base64", b"openssl"),
        rb"\|\s{0,8}(?:sudo\s{1,8})?(?:/bin/)?(?:ba|z|da)?sh(?![\w.-])",
        reach=256,
        techniques=("T1059.004",),
    ),
    _rule(
        "reverse_shell",
        60,
        "Connects a shell to a network socket",
        (b"/dev/tcp/", b"/dev/udp/", b"nc -", b"ncat", b"netcat", b"nc.exe", b"os.dup2", b"nc "),
        rb"(?<![\w.-])(?:ba|z)?sh\s{1,8}-i\s{0,8}[>&|0-9]{1,4}\s{0,8}(?:/dev/(?:tcp|udp)/|&?\s{0,4}/dev/(?:tcp|udp)/)|(?<![\w.-])(?:nc|ncat|netcat)(?:\.exe)?\s[^\n|;]{0,80}?-[a-z]{0,4}[ec]\s{1,8}(?:/bin/|cmd|powershell)"
        rb"|os\.dup2\(\s{0,8}\w{1,20}\.fileno\(\)",
        techniques=("T1059.004",),
    ),
    _rule(
        "base64_decode",
        5,
        "Decodes Base64 data",
        (b"base64", b"atob", b"certutil"),
        rb"frombase64string|base64\.b64decode|base64_decode\s{0,8}\(|base64\s{1,8}(?:-d|--decode)\b|(?<![\w.])atob\s{0,8}\(|certutil(?:\.exe)?\s{1,8}[-/]decode",
        techniques=("T1140",),
        executable_points=1,
    ),
    _rule(
        "decode_and_execute",
        25,
        "Decodes text and executes it in one expression",
        (
            b"atob",
            b"unescape",
            b"base64",
            b"gzinflate",
            b"gzuncompress",
            b"str_rot13",
            b"fromcharcode",
            b"zlib.decompress",
            b"__import__",
            b"bytes.fromhex",
            b"codecs.decode",
            b"strreverse",
            b"marshal.loads",
        ),
        rb"(?:exec|eval|assert|execute(?:global)?|function|iex)\s{0,8}\(\s{0,8}(?:compile\s{0,4}\(\s{0,4})?(?:atob|unescape|base64_decode|gzinflate|gzuncompress|str_rot13|string\.fromcharcode|base64\.b64decode|zlib\.decompress|__import__|bytes\.fromhex|codecs\.decode|strreverse|marshal\.loads)\b",
        techniques=("T1140",),
    ),
    _rule(
        "assembly_load",
        12,
        "Loads a .NET assembly from memory",
        (b"]::load",),
        rb"reflection\.assembly\]::load(?:file|from|withpartialname)?\s{0,4}\(|\]::load\s{0,4}\(",
        techniques=("T1620",),
    ),
    _rule(
        "script_shell",
        6,
        "Script shell automation object",
        (b"wscript.shell", b"shell.application"),
        rb"wscript\.shell|shell\.application",
        executable_points=1,
    ),
    _rule(
        "visual_basic_object",
        3,
        "Creates a COM object from Visual Basic",
        (b"createobject",),
        rb"createobject\s{0,8}\(",
        techniques=("T1059.005",),
        executable_points=0,
    ),
    _rule(
        "jscript_object",
        3,
        "Creates an ActiveX object from JavaScript",
        (b"activexobject",),
        rb"activexobject\s{0,8}\(",
        techniques=("T1059.007",),
        executable_points=0,
    ),
    _rule(
        "script_file_write",
        5,
        "Script writes a binary stream to disk",
        (b"adodb.stream", b".savetofile"),
        rb"adodb\.stream|\.savetofile\b",
        executable_points=1,
    ),
    _rule(
        "script_run",
        4,
        "Runs a program from script",
        (b".run", b".shellexecute", b".exec", b"start-process", b"diagnostics.process"),
        rb"\.run\s{0,4}[(\"']|\.shellexecute\s{0,4}[(\"']|\.exec\s{0,4}\([\"']|(?<![\w-])start-process\b|\[(?:system\.)?diagnostics\.process\]::start",
        executable_points=0,
    ),
    _rule(
        "mshta_remote",
        30,
        "mshta given a URL or inline script",
        (b"mshta",),
        rb"mshta(?:\.exe)?[\"']?\s{1,20}[\"']?(?:https?:|javascript:|vbscript:|\\\\)",
        techniques=("T1218.005",),
    ),
    _rule(
        "regsvr32_remote",
        35,
        "regsvr32 given a remote scriptlet",
        (b"regsvr32",),
        rb"/i:[\"']?(?:https?|ftp)://|scrobj\.dll",
        techniques=("T1218.010",),
    ),
    _rule(
        "rundll32_script",
        35,
        "rundll32 running inline script",
        (b"rundll32",),
        rb"rundll32(?:\.exe)?[\"']?\s{1,20}[\"']?(?:javascript:|vbscript:|\\\\)",
        techniques=("T1218.011",),
    ),
    _rule(
        "wmi_process_create",
        12,
        "Starts a process through WMI",
        (b"win32_process", b"process"),
        rb"process\s{1,8}call\s{1,8}[\"']?create|win32_process[^\n]{0,40}(?:\.create\b|-name\s{1,8}[\"']?create)|\[wmiclass\][\"']?[^\n]{0,20}win32_process",
        techniques=("T1047",),
    ),
    _rule(
        "scheduled_task",
        8,
        "Creates a scheduled task",
        (b"schtasks", b"register-scheduledtask"),
        rb"schtasks(?:\.exe)?[\"']?\s{1,20}(?:/[^\n]{0,60}?)?/create\b|(?<![\w-])register-scheduledtask\b",
        techniques=("T1053.005",),
        executable_points=4,
    ),
    _rule(
        "run_key",
        3,
        "Names a registry autorun key",
        (b"currentversion\\",),
        rb"currentversion\\{1,2}run(?:once)?(?![a-z])",
        executable_points=1,
    ),
    _rule(
        "run_key_write",
        15,
        "Writes a registry autorun key",
        (b"currentversion\\run", b"currentversion\\\\run"),
        rb"(?<![\w.-])(?:reg(?:\.exe)?\s{1,8}add|(?:set|new)-itemproperty|\.regwrite)\b",
        reach=256,
        techniques=("T1547.001",),
    ),
    _rule(
        "recovery_disabled",
        40,
        "Deletes backups or disables recovery",
        (b"vssadmin", b"wmic", b"wbadmin", b"bcdedit"),
        rb"delete\s{1,8}shadows|shadowcopy\s{1,8}delete|delete\s{1,8}(?:systemstatebackup|catalog|backup)\s{1,8}-(?:quiet|keepversions)|recoveryenabled[}\"']?\s{1,8}(?:no|off)\b|bootstatuspolicy\s{1,8}ignoreallfailures|resize\s{1,8}shadowstorage\s{1,8}/for",
        techniques=("T1490",),
        executable_points=30,
    ),
    _rule(
        "security_tool_disabled",
        35,
        "Disables or excludes from security tooling",
        (b"disable", b"-exclusion"),
        rb"disable(?:realtimemonitoring|behaviormonitoring|ioavprotection|scriptscanning|antispyware|antivirus)[\"']?\s{1,8}(?:-value\s{1,8}|/t\s{1,8}reg_dword\s{1,8}/d\s{1,8})?[\"']?(?:\$?true|1)\b|(?:add|set)-mppreference\s{1,8}-exclusion(?:path|process|extension)\s{1,8}\S",
        techniques=("T1685",),
    ),
    _rule(
        "amsi_tampering",
        35,
        "Refers to AMSI internals from script",
        (b"amsi",),
        rb"amsiinitfailed|amsicontext\b[^\n]{0,80}setvalue|amsiutils[\"')]",
        techniques=("T1685",),
    ),
    _rule(
        "event_logs_cleared",
        30,
        "Clears Windows event logs",
        (b"wevtutil", b"clear-eventlog"),
        rb"wevtutil(?:\.exe)?\s{1,8}(?:cl|clear-log)\s|(?<![\w-])clear-eventlog\s{1,8}-",
        techniques=("T1685.005",),
    ),
    _rule(
        "credential_theft",
        45,
        "Credential-dumping command",
        (b"sekurlsa", b"lsadump", b"kerberos::", b"mimikatz", b"comsvcs", b"procdump"),
        rb"sekurlsa::|lsadump::|kerberos::golden|invoke-mimikatz|comsvcs(?:\.dll)?[\"']?[\s,]{1,8}(?:#\+?0{0,3}24|minidump)\b|procdump(?:64)?(?:\.exe)?\s[^\n]{0,60}lsass",
        techniques=("T1003.001",),
        executable_points=20,
    ),
    _rule("lsass_name", 1, "Names the LSASS process", (b"lsass",), rb"(?<![\w])lsass(?:\.exe|\.dmp)?(?![\w])"),
    _rule("process_dump_api", 1, "Process memory dump API", (b"minidumpwritedump",), rb"minidumpwritedump"),
    _rule(
        "web_shell",
        60,
        "Runs a request parameter as code or a command",
        (b"$_", b"request"),
        rb"(?:eval|assert|system|passthru|shell_exec|exec|popen|proc_open)\s{0,8}\(\s{0,8}@?(?:base64_decode\s{0,4}\(\s{0,4})?(?:\$_(?:get|post|request|cookie|server)\b|request(?:\.\w{1,20})?\s{0,4}[(\[])|eval\s{1,8}request\s{0,4}[(\[]|runtime\.getruntime\(\)\.exec\s{0,4}\(\s{0,4}request\.",
        techniques=("T1505.003",),
    ),
    _rule(
        "auto_macro",
        5,
        "Office automatic macro name",
        (b"open", b"autoexec", b"_close"),
        rb"(?<![\w])(?:auto_?open|autoexec|document_open|documentopen|workbook_open|auto_close|document_close)(?![\w])",
        executable_points=0,
    ),
    _rule("pdf_open_action", 3, "PDF automatic action", (b"/openaction",), rb"/openaction\b", only_in=PDF_LIKE),
    _rule("pdf_javascript", 5, "PDF JavaScript", (b"/javascript",), rb"/javascript\b", only_in=PDF_LIKE),
    _rule(
        "pdf_launch", 30, "PDF action that launches a program", (b"/launch",), rb"/s\s{0,8}/launch\b", only_in=PDF_LIKE
    ),
    _rule(
        "virtual_memory_api",
        2,
        "Allocates or reprotects memory",
        (b"virtual",),
        rb"(?:virtualalloc|virtualprotect|ntallocatevirtualmemory|ntprotectvirtualmemory|zwallocatevirtualmemory)(?:ex)?",
        executable_points=1,
    ),
    _rule(
        "process_create_api",
        2,
        "Process-creation API",
        (b"createprocess", b"winexec", b"shellexecute"),
        rb"createprocess|winexec\b|shellexecute",
        executable_points=1,
    ),
    _rule(
        "remote_memory_write",
        5,
        "Writes another process's memory",
        (b"writeprocessmemory", b"writevirtualmemory", b"mapviewofsection"),
        rb"writeprocessmemory|(?:nt|zw)writevirtualmemory|(?:nt|zw)mapviewofsection",
        executable_points=2,
    ),
    _rule(
        "remote_thread",
        6,
        "Starts or redirects code in another process",
        (
            b"createremotethread",
            b"createthreadex",
            b"rtlcreateuserthread",
            b"queueuserapc",
            b"setthreadcontext",
            b"setcontextthread",
            b"queueapcthread",
        ),
        rb"createremotethread|(?:nt|zw)createthreadex|rtlcreateuserthread|(?:nt)?queueuserapc|(?:nt|zw|wow64)?setthreadcontext|(?:nt|zw)setcontextthread|(?:nt|zw)queueapcthread",
        executable_points=3,
    ),
    _rule(
        "process_unmap",
        4,
        "Unmaps process memory",
        (b"unmapviewofsection",),
        rb"(?:nt|zw)unmapviewofsection",
        executable_points=1,
    ),
    _rule(
        "keyboard_capture_api",
        3,
        "Reads keyboard state",
        (b"getasynckeystate", b"getkeyboardstate", b"getrawinputdata"),
        rb"getasynckeystate|getkeyboardstate|getrawinputdata",
        executable_points=0,
    ),
    _rule(
        "window_hook_api",
        2,
        "Installs a window hook",
        (b"setwindowshookex",),
        rb"setwindowshookex",
        executable_points=0,
    ),
    _rule(
        "embedded_pe",
        15,
        "Windows executable carried inside another file type",
        (b"this program cannot be run in dos mode", b"tvqqaamaaaaeaaaa", b"tvpqaaiaaaaeaa8a", b"4d5a900003000000"),
        rb"this program cannot be run in dos mode|tvqqaamaaaaeaaaa|tvpqaaiaaaaeaa8a|4d5a900003000000",
        only_in=CARRIERS,
    ),
)

POWERSHELL_RUN = frozenset({"powershell_invocation", "powershell_program"})
DOWNLOADERS = frozenset({"powershell_download", "script_http_client", "api_download", "tool_download", "unix_download"})
CODE_EVALUATION = frozenset({"dynamic_execution", "assembly_load", "decode_and_execute"})
MEMORY_APIS = frozenset({"virtual_memory_api", "remote_memory_write"})
REMOTE_URLS = frozenset({"url_public"})

COMBINATIONS = (
    Combination(
        "download_and_execute",
        "Downloads content and evaluates it as code",
        30,
        (DOWNLOADERS, CODE_EVALUATION),
        ("T1105",),
    ),
    Combination(
        "decode_and_load",
        "Decodes embedded data and loads it as an assembly",
        25,
        (frozenset({"base64_decode"}), frozenset({"assembly_load"})),
        ("T1620",),
    ),
    Combination(
        "hidden_or_encoded_powershell",
        "PowerShell with an encoded command or hidden window",
        30,
        (POWERSHELL_RUN, frozenset({"encoded_command", "hidden_window"})),
    ),
    Combination(
        "powershell_with_url",
        "PowerShell invocation together with a public URL",
        20,
        (POWERSHELL_RUN, REMOTE_URLS),
    ),
    Combination(
        "powershell_with_memory_api",
        "PowerShell invocation together with memory-allocation or remote-memory APIs",
        20,
        (POWERSHELL_RUN, MEMORY_APIS),
    ),
    Combination(
        "powershell_url_and_memory_api",
        "PowerShell, a public URL and memory APIs all present",
        15,
        (POWERSHELL_RUN, REMOTE_URLS, MEMORY_APIS),
    ),
    Combination(
        "script_dropper",
        "Script downloads or writes a file and runs a program",
        30,
        (
            frozenset({"script_http_client", "powershell_download", "script_file_write", "tool_download"}),
            frozenset({"script_shell", "script_run"}),
        ),
    ),
    Combination(
        "api_download_and_run",
        "Downloads a URL to a file and starts a process",
        25,
        (frozenset({"api_download"}), frozenset({"process_create_api"}), REMOTE_URLS),
    ),
    Combination(
        "process_injection",
        "Writes to another process and starts code there",
        25,
        (frozenset({"remote_memory_write"}), frozenset({"remote_thread"})),
        ("T1055",),
    ),
    Combination(
        "process_hollowing",
        "Creates a process, unmaps its image, rewrites it and redirects its thread",
        20,
        (
            frozenset({"process_create_api"}),
            frozenset({"process_unmap"}),
            frozenset({"remote_memory_write"}),
            frozenset({"remote_thread"}),
        ),
        ("T1055.012",),
    ),
    Combination(
        "macro_runs_program",
        "Automatic macro that starts a program or script object",
        30,
        (
            frozenset({"auto_macro"}),
            frozenset(
                {
                    "script_shell",
                    "script_run",
                    "process_create_api",
                    "powershell_invocation",
                    "cmd_invocation",
                    "script_http_client",
                    "api_download",
                }
            ),
        ),
        ("T1059.005",),
    ),
    Combination(
        "pdf_automatic_script",
        "PDF that runs JavaScript when opened",
        25,
        (frozenset({"pdf_open_action"}), frozenset({"pdf_javascript"})),
        ("T1059.007",),
    ),
    Combination(
        "keyboard_hook",
        "Keyboard capture API together with a window hook",
        10,
        (frozenset({"keyboard_capture_api"}), frozenset({"window_hook_api"})),
        ("T1056.001",),
    ),
    Combination(
        "lsass_dump",
        "Memory-dump API together with the LSASS process name",
        25,
        (frozenset({"process_dump_api"}), frozenset({"lsass_name"})),
        ("T1003.001",),
    ),
    Combination(
        "document_runs_interpreter",
        "Document, image or shortcut that carries an interpreter command",
        25,
        (frozenset({"powershell_invocation", "cmd_invocation", "mshta_remote", "rundll32_script"}),),
        families=frozenset({"document", "image", "shortcut"}),
    ),
)

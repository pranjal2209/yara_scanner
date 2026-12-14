import "math"

rule Win_RAT_Remcos_JS_Dropper
{
    meta:
        description = "Detects JScript droppers associated with Remcos RAT"
        malware     = "Remcos RAT"
        date        = "2026-12-15"
        tlp         = "CLEAR"
        mitre_attck = "Execution, Defense Evasion"

    strings:
        $ax_fso       = /new\s+ActiveXObject\s*\(\s*["']Scripting\.?["']\s*\+\s*["']FileSystemObject["']\s*\)/ nocase ascii wide
        $ax_fso_p     = "Scripting.FileSystemObject" nocase ascii wide
        $ax_wsh       = /new\s+ActiveXObject\s*\(\s*["']WScript\.?["']\s*\+\s*["']\.?Shell["']\s*\)/ nocase ascii wide
        $ax_wsh_p     = "WScript.Shell" nocase ascii wide
        $temp_dir     = "GetSpecialFolder(2)" ascii wide
        $wscript_exec = /wscript(\.exe)?\b[^\r\n"']*(\/\/b|\/\/nologo)/i ascii wide
        $retry_write  = /CreateTextFile\s*\([^\r\n;]+\)[^\r\n;]{0,120}\.Write\s*\(/ ascii wide
        $join_crlf    = /\[\s*\]\.join\s*\(\s*String\.fromCharCode\s*\(\s*13\s*,\s*10\s*\)\s*\)/ ascii wide

    condition:
        filesize < 2MB
        and (
            (
                ($ax_fso or $ax_fso_p)
                and ($ax_wsh or $ax_wsh_p)
                and $temp_dir
                and $wscript_exec
            )
            or (
                $join_crlf
                and $retry_write
                and $wscript_exec
            )
        )
        and math.entropy(0, filesize) < 7.8
}
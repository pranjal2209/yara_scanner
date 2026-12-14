import "math"

rule Win_Stealer_AgentTesla_JS_Loader
{
    meta:
        description = "Detects obfuscated JScript loaders associated with Agent Tesla"
        malware     = "Agent Tesla"
        date        = "2026-12-15"
        tlp         = "CLEAR"
        mitre_attck = "Execution, Defense Evasion"

    strings:
        $comment_parse = /substring\s*\(\s*0\s*,\s*2\s*\)\s*===\s*["']\/\/["'].{0,600}parseInt\s*\([^\r\n;]+\)\s*\^/ ascii wide
        $charcode_join = /String\.fromCharCode\s*\(\s*\d+\s*\)\s*\+\s*String\.fromCharCode\s*\(/ ascii wide
        $self_read     = /OpenTextFile\s*\(\s*WScript\.ScriptFullName/ ascii wide
        $ax_fso        = "Scripting.FileSystemObject" nocase ascii wide
        $ax_wsh        = "WScript.Shell" nocase ascii wide
        $proc_env      = /Environment\s*\(\s*["']Process["']\s*\)/ ascii wide
        $ps_path       = /WindowsPowerShell\\v1\.0\\powershell\.exe/i ascii wide
        $ps_flags      = /"-NoProfile".{0,120}"-NonInteractive"/ ascii wide
        $ws_quit       = /WScript\.Quit\s*\(/ ascii wide

    condition:
        filesize < 1MB
        and $ax_fso
        and $ax_wsh
        and $self_read
        and $proc_env
        and (
            $comment_parse
            or ($ps_path and $ps_flags and $charcode_join)
        )
        and $ws_quit
        and math.entropy(0, filesize) < 7.8
}
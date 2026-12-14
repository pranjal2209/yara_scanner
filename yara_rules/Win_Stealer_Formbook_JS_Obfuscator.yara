rule Win_Stealer_Formbook_JS_Obfuscator
{
    meta:
        description = "Detects obfuscated JavaScript samples with array rotation and helper functions"
        malware     = "Formbook"
        date        = "2026-12-15"
        tlp         = "CLEAR"
        mitre_attck = "Defense Evasion, Execution"

    strings:
        $rot_loop   = /while\s*\(\s*!!\[\]\s*\)\s*\{.{0,600}parseInt\s*\([^\r\n;]+\)\s*\/.{0,400}push\s*\([^\r\n;]*shift\s*\(\s*\)\s*\)/ ascii wide
        $junk_fn    = /function\s+[A-Za-z0-9_]+\s*\(\s*\)\s*\{\s*var\s+[A-Za-z0-9_]+\s*=\s*0x[0-9a-fA-F]+,\s*[A-Za-z0-9_]+\s*=\s*0x[0-9a-fA-F]+;\s*return\s+[A-Za-z0-9_]+\s*\+\s*[A-Za-z0-9_]+;\s*\}/ ascii wide
        $hyphen_str = /-[A-Za-z0-9_.]{1,6}-.{0,200}new\s+ActiveXObject\s*\(/ ascii wide
        $activex    = "new ActiveXObject(" ascii wide

    condition:
        filesize < 1MB
        and $activex
        and (
            ($rot_loop and $junk_fn)
            or ($junk_fn and $hyphen_str)
            or ($rot_loop and $hyphen_str)
        )
}
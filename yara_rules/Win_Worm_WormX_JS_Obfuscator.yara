rule Win_Worm_WormX_JS_Obfuscator
{
    meta:
        description = "Detects obfuscated JavaScript fragments with rotation loops and sentinel values"
        malware     = "WormX"
        date        = "2026-12-15"
        tlp         = "CLEAR"
        mitre_attck = "Defense Evasion, Execution"

    strings:
        $rot_loop  = /while\s*\(\s*!!\[\]\s*\)\s*\{.{0,600}parseInt\s*\([^\r\n;]+\)\s*\/.{0,400}push\s*\([^\r\n;]*shift\s*\(\s*\)\s*\)/ ascii wide
        $junk_fn   = /function\s+[A-Za-z0-9_]+\s*\(\s*\)\s*\{\s*var\s+[A-Za-z0-9_]+\s*=\s*0x[0-9a-fA-F]+,\s*[A-Za-z0-9_]+\s*=\s*0x[0-9a-fA-F]+;\s*return\s+[A-Za-z0-9_]+\s*\+\s*[A-Za-z0-9_]+;\s*\}/ ascii wide
        $sentinel  = "0xdeadbeef" ascii wide
        $decoy_str = "pavlefsh" ascii wide

    condition:
        filesize < 1MB
        and (
            ($rot_loop and $junk_fn)
            or ($junk_fn and $sentinel and $decoy_str)
            or ($rot_loop and $sentinel)
        )
}
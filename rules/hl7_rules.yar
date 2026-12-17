/*
   ZephyrScan HL7 v2 rules.

   HL7 v2 messages are pipe-delimited segments. The threats here are
   injection into downstream systems (EMR, interface engines) rather than
   markup attacks.
*/

rule hl7_command_injection
{
    meta:
        severity = "warn"
        description = "Shell-style command substitution sequence in a field value"

    strings:
        $subst = "$("
        $backtick = "`"
        $pipe = "|sh"
        $bash = "/bin/bash"
        $sh_c = "sh -c"

    condition:
        any of them
}

rule hl7_sql_injection
{
    meta:
        severity = "critical"
        description = "SQL injection sequence in a field value"

    strings:
        $union = "union select" nocase
        $drop = "drop table" nocase
        $or_eq = "' or '1'='1" nocase
        $comment = "--"
        $semicolon_drop = "; drop" nocase

    condition:
        any of them
}

rule hl7_script_injection
{
    meta:
        severity = "critical"
        description = "Script markup smuggled through an HL7 field"

    strings:
        $script = "<script" nocase
        $js_uri = "javascript:" nocase
        $onerror = "onerror=" nocase

    condition:
        any of them
}

rule hl7_segment_flood
{
    meta:
        severity = "warn"
        description = "Abnormally high segment count, indicative of a resource-exhaustion attempt"

    strings:
        $seg = /\r[A-Z][A-Z0-9]{2}\|/

    condition:
        #seg > 5000
}

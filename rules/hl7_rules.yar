/*
   ZephyrScan HL7 v2 规则。

   HL7 v2 消息是以竖线分隔的段。此处的威胁是对下游系统（EMR、接口引擎）
   的注入，而非标记语言攻击。
*/

rule hl7_command_injection
{
    meta:
        severity = "warn"
        description = "字段值中的 shell 风格命令替换序列"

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
        description = "字段值中的 SQL 注入序列"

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
        description = "通过 HL7 字段夹带的脚本标记"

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
        description = "异常高的段数量，表明存在资源耗尽攻击"

    strings:
        $seg = /\r[A-Z][A-Z0-9]{2}\|/

    condition:
        #seg > 5000
}

/*
   ZephyrScan XML 规则。

   从 Phase 2 起由 yara-x 后端加载。在此之前，src/pipeline/rules.rs 中的
   内置特征覆盖相同范围。

   严重度约定：
     critical —— 始终拦截
     warn     —— 计入可疑分数
*/

rule eicar_test_file
{
    meta:
        severity = "critical"
        description = "EICAR 标准反病毒测试文件"

    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

    condition:
        $eicar
}

rule xml_external_entity
{
    meta:
        severity = "critical"
        description = "XML 实体声明，XXE 和实体扩展攻击的载体"
        reference = "CWE-611"

    strings:
        $entity = "<!ENTITY" nocase
        $doctype = "<!DOCTYPE" nocase

    condition:
        $entity and $doctype
}

rule xml_xinclude_remote
{
    meta:
        severity = "warn"
        description = "可能引用外部内容的 XInclude 指令"

    strings:
        $xi = "xi:include" nocase
        $href = "href=" nocase

    condition:
        $xi and $href
}

rule xml_embedded_xslt
{
    meta:
        severity = "critical"
        description = "嵌入式 XSLT 样式表，可执行转换并读取本地文件"

    strings:
        $stylesheet = "xsl:stylesheet" nocase
        $transform = "xsl:transform" nocase

    condition:
        any of them
}

rule xml_active_content
{
    meta:
        severity = "critical"
        description = "文档载荷中的活动内容元素"

    strings:
        $script = "<script" nocase
        $iframe = "<iframe" nocase
        $object = "<object" nocase
        $js_uri = "javascript:" nocase

    condition:
        any of them
}

rule xml_billion_laughs
{
    meta:
        severity = "critical"
        description = "嵌套实体扩展模式（billion laughs）"

    strings:
        $entity = "<!ENTITY" nocase
        $ref = /&[a-zA-Z_][a-zA-Z0-9_.]*;/

    condition:
        #entity > 0 and #ref > 10
}

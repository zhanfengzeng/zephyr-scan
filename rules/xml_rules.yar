/*
   ZephyrScan XML rules.

   Loaded by the yara-x backend from Phase 2 onward. Until then the built-in
   signatures in src/pipeline/rules.rs cover the same ground.

   Severity convention:
     critical — always blocks
     warn     — contributes to the suspicion score
*/

rule xml_external_entity
{
    meta:
        severity = "critical"
        description = "XML entity declaration, the vehicle for XXE and entity-expansion attacks"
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
        description = "XInclude directive that may reference external content"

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
        description = "Embedded XSLT stylesheet, which can execute transformations and read local files"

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
        description = "Active content element inside a document payload"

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
        description = "Nested entity expansion pattern (billion laughs)"

    strings:
        $entity = "<!ENTITY" nocase
        $ref = /&[a-zA-Z_][a-zA-Z0-9_.]*;/

    condition:
        #entity > 0 and #ref > 10
}

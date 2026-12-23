section: Detection

- **XML parsers that load external entities (XXE) in `--repo`.** A new rule,
  `xml-external-entities` (CWE-611): libxmljs with `noent: true`; lxml with
  `resolve_entities=True`, or a parse of request data with lxml's default
  parser (possible match: lxml made it safe in 5.0, and `iterparse` in 6.1);
  xml.sax with the external-entities feature on; and a Java
  `DocumentBuilderFactory`, `SAXParserFactory`, `XMLReaderFactory` or StAX
  `XMLInputFactory` that never turns DTDs or external entities off. High when
  request or upload data reaches the parser, else medium. xml.etree, minidom, defusedxml, xmldom, xml2js and
  fast-xml-parser are not reported. On the development half of the E23
  benchmark it found all 88 vulnerable XXE cases and none of the 90 safe ones;
  it was tuned on that half in two rounds. Scored once on the held-out half, before
  the last review fixes: all 92 vulnerable cases (53 at high) and none of the 90
  safe ones. Java files are new to `--repo`, so
  one over 4 MiB, or one it may not read, now ends the scan incomplete (exit 2).
  `explain_finding` knows the rule. Limits in
  [docs/commands/scan.md](docs/commands/scan.md#xml-parsers-that-load-external-entities).

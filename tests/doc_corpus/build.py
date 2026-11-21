"""
Build the Office-document test set as an encrypted zip (password: infected).

Run inside the MalSight image, so no document is written loose on Windows:

    docker run --rm -v E:/Malsight/tests/doc_corpus:/corpus:ro \
        -v E:/Malsight/inbox:/out --user root --entrypoint python \
        malsight:1.0 -I /corpus/build.py

Two sources:

* oletools' own test documents (github.com/decalage2/oletools, BSD licence),
  fetched at a pinned commit. They are benign files built to exercise each
  detection: VBA and Excel 4.0 macros, DDE fields, encryption with Office's
  default password, embedded objects, external links, and clean controls.
* Three documents crafted here: a remote template injection, a DDEAUTO field
  whose command only echoes text, and a clean document. Hosts use the
  reserved .example TLD; nothing in them can run anything harmful.
"""
import hashlib
import io
import os
import urllib.request
import zipfile

import pyzipper

OLETOOLS_COMMIT = "ec10260989dbc48b9109e3d05d22beee19cf2333"
RAW = "https://raw.githubusercontent.com/decalage2/oletools/{0}/tests/test-data/{1}"

# (path in oletools' test-data, name in the test set)
OLETOOLS_FILES = [
    ("olevba/sample_with_vba.ppt", "o_vba_macros.ppt"),
    ("excel4-macros/excel4_sample_macro.xlsm", "o_xlm_macros.xlsm"),
    ("excel4-macros/excel4_sample_macro.xls", "o_xlm_macros.xls"),
    ("msodde/dde-test.docx", "o_dde.docx"),
    ("msodde/dde-test.xlsx", "o_dde.xlsx"),
    ("msodde/harmless-clean.docx", "o_clean.docx"),
    ("msodde/harmless-clean.doc", "o_clean.doc"),
    ("encrypted/autostart-encrypt-standardpassword.xlsm", "o_encrypted_autostart.xlsm"),
    ("encrypted/encrypted.docx", "o_encrypted_unknown.docx"),
    ("oleobj/embedded-simple-2007.docx", "o_embedded_simple.docx"),
    ("oleobj/sample_with_calc_embedded.doc", "o_embedded_calc.doc"),
    ("oleobj/sample_with_lnk_file.doc", "o_embedded_lnk.doc"),
    ("oleobj/external_link/sample_with_external_link_to_doc.docx", "o_external_link.docx"),
    ("rtfobj/issue_251.rtf", "o_rtf_object.rtf"),
]

_CONTENT_TYPES = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
    '<Default Extension="xml" ContentType="application/xml"/>'
    '<Override PartName="/word/document.xml" ContentType="application/'
    'vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
    '<Override PartName="/word/settings.xml" ContentType="application/'
    'vnd.openxmlformats-officedocument.wordprocessingml.settings+xml"/>'
    '</Types>')
_ROOT_RELS = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
    'relationships/officeDocument" Target="word/document.xml"/></Relationships>')
_DOC_RELS = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
    'relationships/settings" Target="settings.xml"/></Relationships>')
_W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'


def _document(body: str) -> str:
    return ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<w:document {0}><w:body>{1}</w:body></w:document>'.format(_W, body))


def _paragraph(text: str) -> str:
    return "<w:p><w:r><w:t>{0}</w:t></w:r></w:p>".format(text)


def _docx(document_xml: str, settings_rels: str | None = None) -> bytes:
    settings = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                '<w:settings {0}>{1}</w:settings>'.format(
                    _W, '<w:attachedTemplate r:id="rId1" xmlns:r="http://schemas.'
                        'openxmlformats.org/officeDocument/2006/relationships"/>'
                    if settings_rels else ""))
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", _CONTENT_TYPES)
        zf.writestr("_rels/.rels", _ROOT_RELS)
        zf.writestr("word/document.xml", document_xml)
        zf.writestr("word/_rels/document.xml.rels", _DOC_RELS)
        zf.writestr("word/settings.xml", settings)
        if settings_rels:
            zf.writestr("word/_rels/settings.xml.rels", settings_rels)
    return buffer.getvalue()


def crafted() -> dict:
    template_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
        'relationships/attachedTemplate" '
        'Target="http://templates.malsight-test.example/invoice.dotm" TargetMode="External"/>'
        '</Relationships>')
    dde_field = (
        '<w:p><w:r><w:fldChar w:fldCharType="begin"/></w:r>'
        '<w:r><w:instrText xml:space="preserve"> DDEAUTO c:\\\\windows\\\\system32\\\\cmd.exe '
        '"/c echo MalSight DDE test - inert" </w:instrText></w:r>'
        '<w:r><w:fldChar w:fldCharType="separate"/></w:r>'
        '<w:r><w:t>Loading</w:t></w:r><w:r><w:fldChar w:fldCharType="end"/></w:r></w:p>')
    return {
        "c_remote_template.docx": _docx(
            _document(_paragraph("Invoice attached. Please enable editing.")), template_rels),
        "c_dde_command.docx": _docx(_document(dde_field + _paragraph("Quarterly report"))),
        "c_clean.docx": _docx(_document(_paragraph("Meeting notes: agenda and minutes."))),
    }


def main() -> None:
    files: dict = {}
    for source, name in OLETOOLS_FILES:
        url = RAW.format(OLETOOLS_COMMIT, source)
        with urllib.request.urlopen(url, timeout=60) as response:   # noqa: S310 - fixed host
            files[name] = response.read()
    files.update(crafted())

    manifest = ["# sha256  name  (oletools files from commit {0})".format(OLETOOLS_COMMIT)]
    target = "/out/office-testset.zip"
    with pyzipper.AESZipFile(target, "w", compression=pyzipper.ZIP_DEFLATED,
                             encryption=pyzipper.WZ_AES) as zf:
        zf.setpassword(b"infected")
        for name in sorted(files):
            zf.writestr(name, files[name])
            manifest.append("{0}  {1}".format(hashlib.sha256(files[name]).hexdigest(), name))
        zf.writestr("SHA256SUMS", "\n".join(manifest) + "\n")
    print("\n".join(manifest))
    print(target, os.path.getsize(target), "bytes")


if __name__ == "__main__":
    main()

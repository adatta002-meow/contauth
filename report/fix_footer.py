"""Rewrite PAGE fields in footers into the canonical multi-run complex-field form
(begin / instrText / separate / cached result / end), which Word, LibreOffice and
PDF converters all evaluate per page."""
import sys, zipfile, re, shutil
src = sys.argv[1]; tmp = src + '.tmp'
zin = zipfile.ZipFile(src); zout = zipfile.ZipFile(tmp, 'w', zipfile.ZIP_DEFLATED)
pat = re.compile(r'<w:r>(<w:rPr>.*?</w:rPr>)<w:fldChar w:fldCharType="begin"/><w:instrText xml:space="preserve">PAGE</w:instrText><w:fldChar w:fldCharType="separate"/><w:fldChar w:fldCharType="end"/></w:r>')
n = 0
for item in zin.infolist():
    data = zin.read(item.filename)
    if re.match(r'word/footer\d+\.xml', item.filename):
        x = data.decode('utf8')
        def r(m):
            rp = m.group(1)
            return (f'<w:r>{rp}<w:fldChar w:fldCharType="begin"/></w:r>'
                    f'<w:r>{rp}<w:instrText xml:space="preserve"> PAGE \\* MERGEFORMAT </w:instrText></w:r>'
                    f'<w:r>{rp}<w:fldChar w:fldCharType="separate"/></w:r>'
                    f'<w:r>{rp}<w:t>1</w:t></w:r>'
                    f'<w:r>{rp}<w:fldChar w:fldCharType="end"/></w:r>')
        x, k = pat.subn(r, x); n += k; data = x.encode('utf8')
    zout.writestr(item, data)
zout.close(); shutil.move(tmp, src); print('page fields fixed:', n)

"""Fast file and editing checks without Java. Run with a freshly built sang."""
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

def check(sang, d):
    p, q = d / "original.xml", d / "output.xml"
    row = '<COMMENT TYPE="pre" ADDRESS="0000">a&amp;b<![CDATA[<raw>]]></COMMENT>'
    def run(source, *args, ok=False):
        p.write_text(source)
        r = subprocess.run([sang, 'annotations', p, q, *args], capture_output=True, timeout=5)
        if (r.returncode == 0) != ok or r.returncode < 0 or p.read_text() != source:
            raise AssertionError((args, r.returncode, r.stderr))
    src = '<PROGRAM><EXTRA a="b"/><COMMENTS>' + row + '</COMMENTS></PROGRAM>'
    run(src, ok=True)
    assert ET.parse(q).findtext('COMMENTS/COMMENT') == 'a&b<raw>'
    assert '<EXTRA a="b"/>' in q.read_text()
    first = q.read_bytes()
    edit = ('comment', '0000', 'pre', 'new')
    run(src, *edit)
    assert q.read_bytes() == first
    q.unlink()
    for bad in ['', '<OTHER/>', '<PROGRAM>', src + src, src.replace('</COMMENTS>', '</NO>'),
                src.replace('ADDRESS="0000"', ''), src.replace(row, row * 2),
                src.replace('0000', '0001'), src.replace('pre', 'post')]:
        run(bad, *edit)
        assert not q.exists()
    run(src.replace(row, '<COMMENT TYPE="pre" ADDRESS="0000"/>'), *edit, ok=True)
    assert ET.parse(q).findtext('COMMENTS/COMMENT') == 'new'
    print('Annotation escaping, extensions, empty comments, no-clobber and nine rejection checks passed')

if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as d:
        check(sys.argv[1], Path(d))

# SPDX-License-Identifier: Apache-2.0
"""Check the published output, including content that used to live in a list item."""
from html.parser import HTMLParser
import json
from pathlib import Path

site = Path(__file__).parent
build = site / 'build'
errors = []
anchors = {}
review = []


class Guide(HTMLParser):
    def __init__(self, name):
        super().__init__()
        self.name = name
        self.ids = set()
        self.article = False
        self.paragraph = None
        self.headings = 0

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if 'id' in attrs:
            self.ids.add(attrs['id'])
        if tag == 'article':
            self.article = True
        if not self.article:
            return
        if tag == 'h1':
            self.headings += 1
        if tag == 'img' and not attrs.get('alt', '').strip():
            errors.append(f'{self.name} has an image without alt text')
        if tag in ('p', 'li'):
            self.paragraph = []

    def handle_data(self, data):
        if self.paragraph is not None:
            self.paragraph.append(data)

    def handle_endtag(self, tag):
        if tag == 'article':
            self.article = False
        if tag in ('p', 'li') and self.paragraph is not None:
            words = ''.join(self.paragraph).split()
            if len(words) > 100:
                review.append(f'{self.name} ({len(words)} words) {" ".join(words[:6])}…')
            if len(words) > 150:
                errors.append(f'Split or review {review[-1]}')
            self.paragraph = None


for page in build.rglob('index.html'):
    name = page.parent.relative_to(build).as_posix()
    guide = Guide(name)
    guide.feed(page.read_text())
    anchors[name] = guide.ids
    if name not in ('.', 'search') and guide.headings != 1:
        errors.append(f'{name} needs one article title')

for old, new in json.loads((site / 'src/legacy.json').read_text()).items():
    target, _, fragment = new.partition('#')
    if (old.split('#')[0] not in anchors or target not in anchors
            or (fragment and fragment not in anchors[target])):
        errors.append(f'Broken bookmark {old} → {new}')

print(f'Checked {len(anchors)} routes. Paragraphs for review: {len(review)}')
for note in review:
    print(note)
if errors:
    raise SystemExit('\n'.join(errors))

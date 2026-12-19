#!/usr/bin/env python3
"""Regenerates static/llms.txt from the docs' own front matter.

llms.txt used to be hand-written, and it drifted: it kept linking the
v0.2.0 spec and describing the method in terms the spec no longer used,
and it never listed pages added later. Every entry is now built from the
`title` and `description` of a page under content/docs/**/index.md, the
same tree gen-llms-full.py and sync-md-twins.py walk, so a page's summary
here changes when the page itself changes. Run this after editing any
page's front matter, before building.
"""
import glob
import os
import re

SRC_ROOT = 'content/docs'
BASE_URL = 'https://guardianspec.org'

# Section for each page, by path relative to SRC_ROOT. A page not listed
# here goes under "Docs". Order within a section: the order below, then
# alphabetical by path.
SECTIONS = ['Docs', 'How-to guides']
PLACEMENT = {
    'index.md': ('Docs', 0),
    'did-guardian-spec-v1.0.0/index.md': ('Docs', 1),
    'registrar/index.md': ('Docs', 2),
    'post-quantum/index.md': ('Docs', 3),
    'prior-art/index.md': ('Docs', 4),
    'how-to/index.md': ('How-to guides', 0),
}

TAIL = f"""## Code

- [GitHub repository](https://github.com/did-method-guardian/did-method-guardian): the reference library (packages/lib), the reference registrar (packages/server), the CLI (packages/cli), the Universal Resolver driver (packages/uni-resolver-driver), the conformance fixtures (interop_tests) and this site's source. Dual-licensed MIT/Apache-2.0.
- [@did-guardian/lib](https://www.npmjs.com/package/@did-guardian/lib) and [@did-guardian/cli](https://www.npmjs.com/package/@did-guardian/cli) on npm.

## Machine-readable

- [requirements.json]({BASE_URL}/requirements.json): every normative requirement of the specification, by its stable REQ id.
- Every page is also served as Markdown: append `index.md` to its URL, or send `Accept: text/markdown`.

## Full text

- [llms-full.txt]({BASE_URL}/llms-full.txt): every page on this site, concatenated into one file.
"""


def front_matter(text):
    """Parses the flat key: value front matter these pages use, including
    YAML folded (>-) and literal (|) block scalars."""
    m = re.match(r'^---\n(.*?)\n---\n', text, re.DOTALL)
    if not m:
        return {}
    fm, key, block = {}, None, None
    for line in m.group(1).splitlines():
        if block is not None and (line.startswith(' ') or not line.strip()):
            block.append(line.strip())
            continue
        if block is not None:
            fm[key] = ' '.join(x for x in block if x)
            block = None
        k, sep, v = line.partition(':')
        if not sep or line.startswith(' '):
            continue
        key, v = k.strip(), v.strip()
        if v in ('>-', '>', '|', '|-'):
            block = []
        else:
            fm[key] = v.strip('"').strip("'")
    if block is not None:
        fm[key] = ' '.join(x for x in block if x)
    return fm


def url_for(rel_path):
    rel_dir = os.path.dirname(rel_path)
    return f'{BASE_URL}/docs/' + (rel_dir + '/' if rel_dir else '')


def placement(rel_path):
    if rel_path in PLACEMENT:
        return PLACEMENT[rel_path]
    if rel_path.startswith('how-to/'):
        return ('How-to guides', 99)
    return ('Docs', 99)


def main():
    pages = glob.glob(os.path.join(SRC_ROOT, '**/index.md'), recursive=True)
    entries = {s: [] for s in SECTIONS}
    root = None
    for page in pages:
        rel = os.path.relpath(page, SRC_ROOT)
        fm = front_matter(open(page, encoding='utf-8').read())
        if fm.get('stage', 'published') != 'published':
            continue
        if rel == 'index.md':
            root = fm
        section, order = placement(rel)
        title, desc = fm.get('title', rel), fm.get('description', '').rstrip('.')
        if rel == 'index.md':
            # The blockquote above already carries this page's description.
            title, desc = 'Guide', 'A plain-language introduction to did:guardian, and the place to start'
        entries[section].append(((order, rel), f'- [{title}]({url_for(rel)}): {desc}.'))

    if root is None:
        raise SystemExit('content/docs/index.md is missing')
    out = [f"# {root['title']}\n", f"> {root['description']}\n"]
    for section in SECTIONS:
        out.append(f'## {section}\n')
        out.extend(line for _, line in sorted(entries[section]))
        out.append('')
    out.append(TAIL)
    text = '\n'.join(out)
    open('static/llms.txt', 'w', encoding='utf-8').write(text)
    print(f'wrote static/llms.txt ({sum(len(v) for v in entries.values())} pages)')


if __name__ == '__main__':
    main()

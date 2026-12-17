# Original gist

A copy of the gist the design started from, taken on 10 December 2026:
<https://gist.github.com/tantaman/94f55b8fcaea98203a8d131c12231190>

| File | What it is | How faithful |
|---|---|---|
| `Lang-maker.md` | The gist's one file | Byte for byte, from the gist's raw link (`/raw/25f0a64973ce7fc6927c769d9ec5ea445752b663/Lang-maker.md`). |
| `comment.md` | The gist's one comment | Transcribed from the rendered page, not from the comment's source. See below. |

## How `comment.md` differs from the comment

The comment's source text could not be fetched, so `comment.md` was converted from the
HTML of the rendered page. The words are unchanged. Three things were done to the form:

- Each line of code is its own paragraph on the page. Runs of those lines were
  regrouped into four fenced code blocks, with non-breaking spaces turned into spaces.
- Four characters appear mis-encoded on the page and were repaired: `—`, `∀`, `ε` and `λ`.
- The page shows the section titles as plain paragraphs, and they were left that way.

The design doc's appendix says how this material maps onto the design and where the
language rules differ.

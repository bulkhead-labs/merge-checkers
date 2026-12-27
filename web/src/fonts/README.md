# Self-hosted fonts

Latin `woff2` subsets self-hosted by the UI so the content security policy
(`default-src 'self'`) needs no external font origin and no `data:` font URLs.
Vite emits these files under `/assets/` because `assetsInlineLimit` is `0`, and
also copies the OFL license texts into `/assets/licenses/` so the built binary
carries them.

| Family | Files | Use | License |
| --- | --- | --- | --- |
| Big Shoulders Stencil Display | `big-shoulders-stencil-display-latin-variable.woff2` (variable, used at weight 800) | Wordmark and sign-in headline only | `licenses/OFL-BigShouldersStencilDisplay.txt` |
| Big Shoulders Display | `big-shoulders-display-latin-variable.woff2` (variable, used at weight 700) | Page headings only | `licenses/OFL-BigShouldersDisplay.txt` |
| Atkinson Hyperlegible | `atkinson-hyperlegible-latin-400.woff2`, `atkinson-hyperlegible-latin-700.woff2` | Body text | `licenses/OFL-AtkinsonHyperlegible.txt` |
| JetBrains Mono | `jetbrains-mono-latin-variable.woff2` (variable, 400–800) | Code, hashes and ids | `licenses/OFL-JetBrainsMono.txt` |

The files are the `latin` subsets served by Google Fonts for the named
families; the OFL license texts are from the upstream Google Fonts repository
(`google/fonts`). Keep the license texts alongside the font files whenever the
font files change.

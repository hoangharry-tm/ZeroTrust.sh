# Diagrams

| File | What it shows |
| --- | --- |
| `perimeter.d2` | the sandbox topology: containers, networks, every crossing from the host, the confirmation path |
| `perimeter-light.svg`, `perimeter-dark.svg` | the same, drawn for light and dark pages |

`perimeter.d2` is the source of truth for what the diagram claims. It was
checked against `internal/sandbox` (the network and container names in
`rewrite.go`, the topology table in `doc.go`) and
[ADR 0001](../../site/src/content/docs/design/adr/0001-three-network-sandbox.md).
If the sandbox topology changes, change the `.d2` file first.

The SVGs draw a subset of the `.d2` edges: the two `docker exec` crossings
that the attack and the confirmation path take. The other crossings (the
agent's `xss_check` into `zt-oracle` during the attack, reads of `zt-oob`'s
records, and resets and seeding) are named in the legend's "Not drawn" line
instead of drawn.

The two SVGs are drawn by hand from it, not rendered by D2, so that they
follow the house style: 2px strokes, radius 2, the sandbox perimeter as a
dashed boundary-amber outline under a solid header band, `zt-proxy` as the
only amber box, and a single 3px path for confirmation. Text is live `<text>`
in IBM Plex Sans and Plex Mono with system fallbacks, so it stays selectable
and readable where Plex is not installed (GitHub serves SVGs as images, so
the fallback is what most readers see).

The light and dark files are identical except for these colours, all from
[`design/tokens.json`](../../design/tokens.json):

| Role | Light | Dark |
| --- | --- | --- |
| background (`surface-0`) | `#F7F7F7` | `#0B0C0D` |
| box fill (`surface-1`) | `#FFFFFF` | `#121314` |
| header band (`surface-2`) | `#EDEDEE` | `#191A1C` |
| lane rules, host outline (`line-strong`) | `#C6C7C9` | `#3A3C40` |
| box strokes, arrows (`text-faint`) | `#66686C` | `#84868A` |
| secondary text (`text-muted`) | `#4D4F53` | `#A6A8AC` |
| legend text (`text-body`) | `#2E3033` | `#C9CBCD` |
| titles, confirmation path (`text-emph`) | `#111213` | `#ECEDEE` |
| perimeter, `zt-proxy` (`accent`) | `#8C5A00` | `#E8A33D` |

To preview the D2 source with the D2 CLI installed:

```sh
d2 docs/diagrams/perimeter.d2 /tmp/perimeter.svg
```

That output uses D2's own layout and theme. It is for checking the topology,
not a replacement for the hand-drawn files; after a topology change, edit
both SVGs to match and check them in a browser in light and dark mode.

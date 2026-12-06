# Bundled JavaScript libraries (offline)

The story app loads no JavaScript from the internet: the presentation room's network can't be trusted.
Each library is copied here and inlined into the page by `story/graph_anim.py`.

| Library | Version | File | License | Source | SHA-256 |
|---|---|---|---|---|---|
| D3 | 7.9.2 | `d3/d3.min.js` | ISC (`d3/LICENSE`) | npm package `d3@7.9.2` (`dist/d3.min.js`), downloaded Dec 6, 2026 | `912111098ea99503a6f4967361d2bbdc9dbf58cf9c678c8e27e5b02d1a07f0c1` |

Smooth chart transitions use Plotly through `st.plotly_chart`: Streamlit ships its own copy of plotly.js,
so that is offline too.

To update D3: `npm pack d3@7` in an empty folder, unpack it, copy `package/dist/d3.min.js` and `package/LICENSE`
here, and update the table.

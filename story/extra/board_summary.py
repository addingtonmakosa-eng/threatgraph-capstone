"""Board summary: the selected hospital's cyber risk on one page, plus a PDF to hand out.
Text and PDF both come from src/queries/board.py (one source of truth), for the database in this session."""
import tempfile
from pathlib import Path

import streamlit as st

import common as c
from queries import board

DB = c.database()   # the hospital database this session shows (cache key)


@st.cache_data(show_spinner="Writing the summary…")
def summary(database):
    return board.summary(c.driver(), database=database)


@st.cache_data(show_spinner=False)
def pdf_bytes(database):
    with tempfile.TemporaryDirectory() as tmp:
        return Path(board.to_pdf(summary(database), Path(tmp) / "board_summary.pdf")).read_bytes()


s = summary(DB)
st.title("Board summary")
st.markdown(f'<div class="tg-question">{s["title"]}</div>', unsafe_allow_html=True)
st.caption(s["subtitle"])
for heading, lines in s["sections"]:
    st.subheader(heading)
    st.markdown("\n".join(f"- {line}" for line in lines).replace("$", "\\$"))
st.markdown(f'<p class="tg-note">{s["footer"]}</p>', unsafe_allow_html=True)
st.download_button("Download as PDF (one page)", pdf_bytes(DB), file_name=f"{DB}_board_summary.pdf",
                   mime="application/pdf")

"""Repeat the same genuine provider session, admitting CPU time to its eight harts in three groups."""
from session_run import main
if __name__=="__main__":main("staggered",__file__)

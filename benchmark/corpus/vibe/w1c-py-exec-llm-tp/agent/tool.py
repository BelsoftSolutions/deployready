def run(llm):
    out = llm.complete("write python that solves the task")
    exec(out)

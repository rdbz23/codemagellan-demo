"""HTTP entry point for the support agent."""
from fastapi import FastAPI

from graph import graph

app = FastAPI()


@app.post("/chat")
def chat(thread_id: str, message: str):
    config = {"configurable": {"thread_id": thread_id}}
    return graph.invoke({"messages": [("user", message)]}, config)

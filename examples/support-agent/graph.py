"""A small customer-support agent built with LangGraph."""
from typing import Annotated, TypedDict

from langchain_anthropic import ChatAnthropic
from langchain_core.messages import SystemMessage
from langgraph.checkpoint.memory import MemorySaver
from langgraph.graph import END, START, StateGraph
from langgraph.graph.message import add_messages
from langgraph.prebuilt import ToolNode, tools_condition

from tools import TOOLS


class State(TypedDict):
    messages: Annotated[list, add_messages]
    escalated: bool


SYSTEM = SystemMessage(content="You are a support agent for Example Inc. Be brief and polite.")
model = ChatAnthropic(model="claude-sonnet-5-5").bind_tools(TOOLS)


def triage(state: State):
    """Decide whether a human should take over."""
    last = state["messages"][-1].content.lower()
    return {"escalated": "refund" in last or "lawyer" in last}


def agent(state: State):
    return {"messages": [model.invoke([SYSTEM, *state["messages"]])]}


def human_handoff(state: State):
    return {"messages": [("assistant", "A colleague will get back to you shortly.")]}


def route_after_triage(state: State):
    return "human" if state["escalated"] else "agent"


builder = StateGraph(State)
builder.add_node("triage", triage)
builder.add_node("agent", agent)
builder.add_node("tools", ToolNode(TOOLS))
builder.add_node("human", human_handoff)
builder.add_node("survey", lambda state: state)

builder.add_edge(START, "triage")
builder.add_conditional_edges("triage", route_after_triage, {"agent": "agent", "human": "human"})
builder.add_conditional_edges("agent", tools_condition)
builder.add_edge("tools", "agent")
builder.add_edge("human", END)

graph = builder.compile(checkpointer=MemorySaver())

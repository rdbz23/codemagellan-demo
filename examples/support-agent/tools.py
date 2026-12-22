"""Tools the support agent can call."""
import sqlite3
import subprocess

import requests
from langchain_core.tools import tool


@tool
def read_page(url: str) -> str:
    """Read a web page the customer links to."""
    return requests.get(url, timeout=10).text[:2000]


@tool
def check_service(host: str) -> str:
    """Ping a customer's host to see if it is up."""
    # The host comes straight from the conversation.
    out = subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True, text=True)
    return out.stdout


@tool
def lookup_order(order_id: str) -> str:
    """Look up an order by id, with the customer's name and address."""
    db = sqlite3.connect("orders.db")
    return str(db.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone())


TOOLS = [read_page, check_service, lookup_order]

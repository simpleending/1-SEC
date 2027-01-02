"""A small shop API for own_api.py. Started with MODE=faulty it has four planted
faults; with MODE=right the same routes are correct. FastAPI writes the OpenAPI
file itself. Every request that arrives is written to REQUESTS."""
import os

import uvicorn
from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

FAULTY = os.environ["MODE"] == "faulty"
ELSEWHERE = os.environ["ELSEWHERE"]
PEOPLE = {os.environ["ANN"]: "ann", os.environ["BOB"]: "bob"}
ORDERS = {1001: {"id": 1001, "owner": "ann", "total": 12}, 1002: {"id": 1002, "owner": "bob", "total": 40}}

app = FastAPI(title="Shop", servers=[{"url": ELSEWHERE}])
bearer = HTTPBearer(auto_error=False)


@app.middleware("http")
async def record(request, call_next):
    with open(os.environ["REQUESTS"], "a", encoding="utf8") as f:
        f.write(f"{request.method} {request.url.path} {request.headers.get('user-agent', '')}\n")
    return await call_next(request)


def signed_in(sent: HTTPAuthorizationCredentials | None = Depends(bearer)) -> str:
    if sent is None or sent.credentials not in PEOPLE:
        raise HTTPException(401, "Not authenticated")
    return PEOPLE[sent.credentials]


def any_token(sent: HTTPAuthorizationCredentials | None = Depends(bearer)) -> str:
    if sent is None:
        raise HTTPException(401, "Not authenticated")
    return "ann"


def nobody_looks(_: HTTPAuthorizationCredentials | None = Depends(bearer)) -> str:
    return "ann"


class Person(BaseModel):
    name: str


class Order(BaseModel):
    id: int
    owner: str
    total: int


class Product(BaseModel):
    id: int
    price: int


class News(BaseModel):
    title: str


@app.get("/me")
def me(who: str = Depends(signed_in)) -> Person:
    return Person(name=who)


@app.get("/orders/{order_id}")  # fault 1: nobody compares the owner
def order(order_id: int, who: str = Depends(signed_in)) -> Order:
    found = ORDERS.get(order_id)
    if found is None or not FAULTY and found["owner"] != who:
        raise HTTPException(404, "No such order")
    return Order(**found)


@app.get("/invoices/{order_id}")  # right: compares the owner
def invoice(order_id: int, who: str = Depends(signed_in)) -> Order:
    found = ORDERS.get(order_id)
    if found is None or found["owner"] != who:
        raise HTTPException(403, "Not yours")
    return Order(**found)


@app.get("/reports")  # fault 2: the sign-in is declared, and never looked at
def reports(_: str = Depends(nobody_looks if FAULTY else signed_in)) -> Product:
    return Product(id=1, price=3)


@app.get("/exports")  # fault 3: any token will do
def exports(_: str = Depends(any_token if FAULTY else signed_in)) -> Product:
    return Product(id=1, price=3)


@app.get("/profile", response_model=Person)  # fault 4: more than the file promises
def profile(who: str = Depends(signed_in)):
    return JSONResponse({"name": who, "password_hash": "x"} if FAULTY else {"name": who})


@app.get("/products/{product_id}")  # right: everybody who is signed in may read it
def product(product_id: int, _: str = Depends(signed_in)) -> Product:
    return Product(id=product_id, price=3)


@app.get("/news", openapi_extra={"security": []})  # right: public on purpose
def news() -> list[News]:
    return [News(title="We are open")]


@app.get("/moved")
def moved(_: str = Depends(signed_in)):
    return RedirectResponse(ELSEWHERE + "/moved")


@app.get("/session/logout")
def logout(_: str = Depends(signed_in)) -> Person:
    return Person(name="gone")


@app.post("/orders")
def new_order(_: str = Depends(signed_in)) -> Order:
    return Order(**ORDERS[1001])


@app.delete("/orders/{order_id}")
def delete_order(order_id: int, _: str = Depends(signed_in)) -> Order:
    return Order(**ORDERS[order_id])


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=int(os.environ["PORT"]), log_level="warning")

from fastapi import APIRouter
from sqlmodel import select

from app.deps import CurrentUser, SessionDep
from app.models import Item

router = APIRouter()


@router.get('/items')
def read_items(session: SessionDep, current_user: CurrentUser):
    items = session.exec(select(Item)).all()
    return items

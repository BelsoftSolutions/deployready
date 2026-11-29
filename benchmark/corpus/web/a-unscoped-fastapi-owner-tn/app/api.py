from fastapi import APIRouter
from sqlmodel import select

from app.deps import CurrentUser, SessionDep
from app.models import Item

router = APIRouter()


@router.get('/items')
def read_items(session: SessionDep, current_user: CurrentUser):
    if current_user.is_superuser:
        statement = select(Item)
    else:
        statement = select(Item).where(Item.owner_id == current_user.id)
    return session.exec(statement).all()

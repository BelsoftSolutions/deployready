from sqlalchemy import Column, Integer, String


class OwnedMixin:
    owner_id = Column(Integer, nullable=False)


class Document(Base, OwnedMixin):
    __tablename__ = 'documents'
    id = Column(Integer, primary_key=True)
    title = Column(String)

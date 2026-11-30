from sqlalchemy import Column, Integer, String


class AuditMixin:
    created_by = Column(String)
    updated_by = Column(String)


class Country(Base, AuditMixin):
    __tablename__ = 'countries'
    id = Column(Integer, primary_key=True)
    code = Column(String)
    name = Column(String)


class Invoice(Base):
    __tablename__ = 'invoices'
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer)

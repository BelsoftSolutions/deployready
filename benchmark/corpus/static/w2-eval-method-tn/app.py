from sqlmodel import Session, select

def list_users(session: Session):
    return session.exec(select(User)).all()

def run(cursor, q):
    cursor.execute(q)
    return db.eval(q)

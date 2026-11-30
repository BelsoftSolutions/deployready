from flask import Blueprint, render_template
from flask_login import login_required

from app.models import Document

bp = Blueprint('docs', __name__)


@bp.get('/documents')
@login_required
def documents():
    rows = Document.query.all()
    return render_template('documents.html', rows=rows)

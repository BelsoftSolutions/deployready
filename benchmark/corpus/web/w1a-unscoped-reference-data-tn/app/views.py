from flask import Blueprint, jsonify
from flask_login import login_required

from app.models import Country

bp = Blueprint('catalog', __name__)


# invoices are filtered by user_id in app/invoices.py; countries are shared reference data
@bp.get('/countries')
@login_required
def countries():
    return jsonify([c.code for c in Country.query.all()])

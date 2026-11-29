from flask import Flask, abort, render_template
from flask_login import current_user, login_required

from models import BankAccount, CashForecast, Order, db

app = Flask(__name__)


def _require_forecast_access(forecast, action):
    if forecast.company_id not in current_user.company_ids:
        abort(403)


def exige_acceso_compania(module, company, action):
    if company not in current_user.companies:
        abort(403)


@app.route("/forecast/<forecast_id>/import")
@login_required
def forecast_import(forecast_id):
    forecast = db.session.get(CashForecast, forecast_id)
    if not forecast:
        abort(404)
    _require_forecast_access(forecast, "editar")
    return render_template("import.html", forecast=forecast)


@app.route("/bank/<account_id>")
@login_required
def bank_account(account_id):
    registro = db.session.get(BankAccount, account_id)
    if not registro:
        abort(404)
    exige_acceso_compania("cash", registro.company, "consultar")
    return render_template("account.html", registro=registro)


@app.route("/orders")
@login_required
def orders():
    return render_template("orders.html", orders=Order.query.filter_by(user_id=current_user.id).all())

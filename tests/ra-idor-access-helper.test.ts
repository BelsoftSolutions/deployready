import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { VulnerabilityDetector } from '../src/analysis/VulnerabilityDetector';

// Real-app benchmark (0.7.1): Flask handlers that load by id and then call `_require_forecast_access(...)` /
// `exige_acceso_compania(...)` were IDOR warnings.
async function idor(handlerGuard: string): Promise<number> {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dr-idor-'));
  const src = [
    'from flask import Flask, abort',
    'from flask_login import login_required, current_user',
    'app = Flask(__name__)',
    '@app.route("/forecast/<forecast_id>/import")',
    '@login_required',
    'def forecast_import(forecast_id):',
    '    forecast = db.session.get(CashForecast, forecast_id)',
    '    if not forecast:',
    '        abort(404)',
    `    ${handlerGuard}`,
    '    return render_template("x.html", forecast=forecast)',
    '@app.route("/orders")',
    '@login_required',
    'def orders():',
    '    return render_template("o.html", orders=Order.query.filter_by(user_id=current_user.id).all())',
  ].join('\n');
  fs.writeFileSync(path.join(root, 'app.py'), src);
  fs.writeFileSync(path.join(root, 'models.py'), 'class Order(db.Model):\n    user_id = db.Column(db.Integer, db.ForeignKey("user.id"))\n');
  const n = (await VulnerabilityDetector.scan(root)).filter((f) => f.rule === 'idor-missing-ownership-check').length;
  fs.rmSync(root, { recursive: true, force: true });
  return n;
}

describe('IDOR: project access helpers count as the ownership check', () => {
  it('recognizes require_*_access and exige_acceso_* calls', async () => {
    expect(await idor('_require_forecast_access(forecast, "editar")')).toBe(0);
    expect(await idor('exige_acceso_compania("cash", forecast.company, "consultar")')).toBe(0);
  });
  it('still flags the handler without one', async () => {
    expect(await idor('pass')).toBe(1);
  });
});

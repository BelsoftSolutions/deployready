/** 0.8.1 route discovery for Python route tables (Django URLconf, DRF routers, Flask add_url_rule / Flask-RESTful / Werkzeug). */
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { CodeParser } from '../src/parser/CodeParser';
import { PythonAdapter, djangoPath, djangoRegexPath } from '../src/parser/adapters/PythonAdapter';
import { unauthenticatedRoutes } from '../src/analysis/routeAuth';

const adapter = new PythonAdapter();
const paths = (src: string, file = 'app/urls.py'): string[] => adapter.parse(file, src).routes.map((r) => `${r.method} ${r.path}`);

function project(files: Record<string, string>): string {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'v081-py-')));
  for (const [f, src] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, f)), { recursive: true });
    fs.writeFileSync(path.join(root, f), src);
  }
  return root;
}

describe('0.8.1 Django URLconf', () => {
  it('converts path() and simple re_path() patterns', () => {
    expect(djangoPath('users/<int:pk>/edit/')).toBe('/users/<pk>/edit/');
    expect(djangoRegexPath('^api/items/(?P<pk>[0-9]+)/$')).toBe('/api/items/<pk>/');
    expect(djangoRegexPath('^feed\\.xml$')).toBe('/feed.xml');
    expect(djangoRegexPath('^(?:a|b)/$')).toBeNull();
  });

  it('reads path / re_path / url routes and skips admin.site.urls', () => {
    const src = `from django.urls import path, re_path, include
from django.contrib import admin
from . import views
urlpatterns = [
    path('admin/', admin.site.urls),
    path('login/', views.login, name='login'),
    path(
        'children/<slug:slug>/',
        views.child_detail,
    ),
    re_path(r'^export/(?P<fmt>[a-z]+)/$', views.export),
]`;
    expect(paths(src)).toEqual(['ALL /login/', 'ALL /children/<slug>/', 'ALL /export/<fmt>/']);
  });

  it('follows include() across files, and DRF routers under their include prefix', async () => {
    const root = project({
      'project/urls.py': `from django.urls import path, include
from rest_framework import routers
from core import views
router = routers.DefaultRouter()
router.register(r'weight', views.WeightViewSet)
urlpatterns = [
    path('api/', include(router.urls)),
    path('core/', include('core.urls')),
]`,
      'core/urls.py': `from django.urls import path
from . import views
urlpatterns = [path('feedings/add/', views.add)]`,
      'core/views.py': 'def add(request): pass\n',
    });
    const g = await CodeParser.analyze(root);
    const got = g.routes.map((r) => `${r.method} ${r.path} ${r.source}`).sort();
    expect(got).toEqual(['ALL /api/weight table', 'ALL /api/weight/<pk> table', 'ALL /core/feedings/add table']);
  });
});

describe('0.8.1 Flask tables and Werkzeug', () => {
  it('reads add_url_rule (with methods and blueprint prefix), add_resource and Rule', () => {
    const src = `from flask import Blueprint
from flask_restful import Api
from werkzeug.routing import Rule
bp = Blueprint('admin', __name__, url_prefix='/admin')
bp.add_url_rule('/users', view_func=users, methods=['GET', 'POST'])
api = Api(app)
api.add_resource(TodoResource, '/todos/<int:id>', '/todo')
rules = [Rule('/info', endpoint='info')]
VIEWS = [('fetch', ('GET', '/')), ('new', ('POST', '/new'))]
routes = [("/data/assets", AllAssetsResource)]`;
    expect(paths(src, 'app/views.py').sort()).toEqual(
      ['ALL /data/assets', 'ALL /info', 'ALL /todo', 'ALL /todos/<int:id>', 'GET /', 'GET /admin/users', 'POST /admin/users', 'POST /new'].sort(),
    );
  });

  it('ignores route-table shapes in non-Flask, non-Django files and in tests', () => {
    expect(paths(`routes = [("/x", FooView)]`, 'lib/x.py')).toEqual([]);
    expect(paths(`from flask import Flask\napp.add_url_rule('/x', view_func=f)`, 'tests/test_x.py')).toEqual([]);
  });

  it('does not read @mock.patch as a PATCH route (0.8.0 bug)', () => {
    const src = `from unittest import mock
@mock.patch('wger.tasks.migrate_db')
def test_x(m): pass
@patch.object(Foo, 'bar')
def test_y(m): pass
@app.patch('/items/<id>')
def upd(id): pass`;
    expect(paths(src, 'app/main.py')).toEqual(['PATCH /items/<id>']);
  });

  it('table routes do not produce missing-auth findings (their handler lives elsewhere)', async () => {
    const root = project({
      'app/views.py': `from flask import Flask\napp = Flask(__name__)\napp.add_url_rule('/admin/delete', view_func=delete_all, methods=['DELETE'])\n`,
    });
    const g = await CodeParser.analyze(root);
    expect(g.routes.length).toBe(1);
    expect(unauthenticatedRoutes(g.routes, new Map([['app/views.py', fs.readFileSync(path.join(root, 'app/views.py'), 'utf8')]]))).toEqual([]);
  });
});

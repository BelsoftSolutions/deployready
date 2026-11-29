import { unauthenticatedRoutes } from '../src/analysis/routeAuth';
import type { Route } from '../src/types';

// Real-app benchmark (0.7.1): `business: CurrentBusiness` where CurrentBusiness = Annotated[Business, Depends(get_current_business)]
// was reported as an unauthenticated DELETE.
const deps = 'from typing import Annotated\nfrom fastapi import Depends\nSessionDep = Annotated[Session, Depends(get_db)]\nCurrentBusiness = Annotated[Business, Depends(get_current_business)]\n';
const menu = [
  '@router.delete("/{item_id}", status_code=204)',
  'def delete_item(item_id: uuid.UUID, session: SessionDep, business: CurrentBusiness) -> None:',
  '    item = _get_or_404(session, business, item_id)',
  '',
  '@router.delete("/open/{item_id}")',
  'def delete_open(item_id: uuid.UUID, session: SessionDep) -> None:',
  '    session.delete(item_id)',
].join('\n');
const route = (line: number, path: string): Route => ({ method: 'DELETE', path, file: 'app/api/menu.py', line, guarded: false } as Route);

describe('FastAPI Annotated auth aliases', () => {
  it('a parameter typed with an auth alias guards the route; get_db alone does not', () => {
    const sources = new Map([['app/core/deps.py', deps], ['app/api/menu.py', menu]]);
    const out = unauthenticatedRoutes([route(1, '/{item_id}'), route(5, '/open/{item_id}')], sources);
    expect(out.map((u) => u.route.path)).toEqual(['/open/{item_id}']);
  });
});

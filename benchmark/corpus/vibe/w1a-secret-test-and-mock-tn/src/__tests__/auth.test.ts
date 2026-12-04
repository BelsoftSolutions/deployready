import { isOurKey } from '../lib/api-keys';

const API_KEY = 'hunter2-staging-9';

test('keys', () => {
  expect(isOurKey(API_KEY)).toBe(false);
});

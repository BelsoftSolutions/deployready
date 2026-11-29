'use server';

import { removePost } from '../../lib/posts';

export async function deletePost(id: string) {
  await removePost(id);
}

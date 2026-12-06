import { handle } from './ingest.js';

export default {
  async fetch(request, env) {
    const status = await handle(request, env);
    return new Response(null, { status });
  },
};

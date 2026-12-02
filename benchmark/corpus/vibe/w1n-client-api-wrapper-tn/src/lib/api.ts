import axios from 'axios';
const api = axios.create({ baseURL: '/' });
export const bookingsApi = {
  create: (d: unknown) => api.post('/api/bookings', d),
  update: (id: string, d: unknown) => api.put('/api/bookings/' + id, d),
  remove: (id: string) => api.delete('/api/bookings/' + id),
};

import axios from "axios";

const api = axios.create({ baseURL: import.meta.env.VITE_API_URL || "/api/v1", timeout: 90000 });

/** Turn any axios error into a short, user-presentable message (backend errors carry error.message). */
export function errMsg(e) {
  return e?.response?.data?.error?.message || (e?.code === "ECONNABORTED" ? "Request timed out." : null) ||
    (e?.message === "Network Error" ? "Cannot reach the backend. Is it running on port 8000?" : e?.message) || "Something went wrong.";
}

export const get = (url, params) => api.get(url, { params }).then((r) => r.data);
export const post = (url, data, params) => api.post(url, data, { params }).then((r) => r.data);
export const patch = (url, data) => api.patch(url, data).then((r) => r.data);
export const del = (url) => api.delete(url).then((r) => r.data);
export const apiBase = api.defaults.baseURL;
export default api;

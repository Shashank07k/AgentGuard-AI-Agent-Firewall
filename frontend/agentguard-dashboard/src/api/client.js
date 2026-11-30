const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || '/api').replace(/\/$/, '');
let credentials = null;

export function setCredentials(username, password) {
  credentials = `Basic ${btoa(`${username}:${password}`)}`;
}

export function clearCredentials() {
  credentials = null;
}

export async function apiRequest(path, options = {}) {
  const response = await fetch(`${API_BASE_URL}${path}`, {
    ...options,
    headers: { Accept: 'application/json', ...(credentials ? { Authorization: credentials } : {}), ...options.headers },
  });
  if (!response.ok) {
    let errorDetail = '';
    try {
      const errorJson = await response.json();
      errorDetail = errorJson.detail || errorJson.message || (typeof errorJson.error === 'string' && errorJson.error !== 'Bad Request' && errorJson.error !== 'Conflict' ? errorJson.error : '');
    } catch {
      // response wasn't JSON
    }
    const defaultMsg = response.status === 401
      ? 'Your session is not authenticated.'
      : response.status === 403
      ? 'Your role is not authorized for this resource.'
      : response.status === 409
      ? 'An account with this username or email already exists.'
      : response.status === 400
      ? 'Invalid request. Please check your inputs.'
      : `API request failed with status ${response.status}`;
    const error = new Error(errorDetail || defaultMsg);
    error.status = response.status;
    error.detail = errorDetail;
    throw error;
  }
  return response.status === 204 ? null : response.json();
}
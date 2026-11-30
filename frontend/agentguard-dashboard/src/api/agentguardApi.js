import { apiRequest } from './client';
export const agentguardApi = {
  getHealth: () => apiRequest('/health'),
  getDashboardStats: () => apiRequest('/dashboard/stats'),
  getRequests: ({ decision, limit } = {}) => { const search = new URLSearchParams(); if (decision) search.set('decision', decision); if (limit) search.set('limit', String(limit)); return apiRequest(`/requests${search.toString() ? `?${search}` : ''}`); },
  getRequest: (requestId) => apiRequest(`/requests/${encodeURIComponent(requestId)}`),
  getThreatSummary: () => apiRequest('/threats/summary'),
  getReviews: () => apiRequest('/reviews'),
  decideReview: (requestId, payload) => apiRequest(`/reviews/${encodeURIComponent(requestId)}/decision`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) }),
  analyzePrompt: (prompt) => apiRequest('/prompts/analyze', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ prompt }) }),
  chatWithAgent: (prompt) => apiRequest('/agent/chat', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ prompt }) }),
  register: (payload) => apiRequest('/auth/register', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) }),
};
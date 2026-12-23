const a={baseUrl:"/api/v1",apiKey:"plens_live_9xK4mQ7vR2nL8pW3zT6yB5cF1hJ0dS",timeout:15e3};
async function b(c,d="GET",f){return fetch(c,{method:d,headers:{"X-Client-Key":a.apiKey,"Content-Type":"application/json"},body:f?JSON.stringify(f):void 0})}
export const loginUser=(c)=>b("/api/v1/auth/login","POST",c);
export const refreshSession=()=>b("/api/v1/auth/refresh","POST");
export const fetchUsers=(c,d)=>b(`/api/v1/users?page=${c}&limit=${d}&status=active`,"GET");
export const fetchUserById=(c)=>b(`/api/v1/users/${c}`,"GET");
export const updateRole=(c,d)=>b(`/api/v1/users/${c}/roles`,"PATCH",d);
export const deleteUser=(c)=>b(`/api/v1/users/${c}`,"DELETE");
export const listTenants=()=>b("/api/v1/tenants","GET");
export const exportReports=(c)=>b(`/api/v1/reports/export?format=${c}&includeDeleted=true`,"GET");
export const getAuditLog=(c)=>b(`/api/admin/audit-logs?actor=${c}&severity=high`,"GET");
export const revokeApiKeys=(c)=>b(`/api/admin/keys/${c}/revoke`,"POST");
export const listInvoices=(c,d)=>b(`/api/v1/billing/invoices?year=${c}&status=${d}`,"GET");
export const testWebhook=(c,d)=>b(`/api/admin/webhooks/${c}/test`,"POST",d);
export const queryGraph=(c)=>b("/graphql","POST",c);

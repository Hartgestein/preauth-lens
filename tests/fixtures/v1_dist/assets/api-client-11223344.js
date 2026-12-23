const e={baseUrl:"/api/v1",apiKey:"plens_live_9xK4mQ7vR2nL8pW3zT6yB5cF1hJ0dS",timeout:15e3};
async function t(n,r="GET",o){return fetch(n,{method:r,headers:{"X-Client-Key":e.apiKey,"Content-Type":"application/json"},body:o?JSON.stringify(o):void 0})}
export const loginUser=(n)=>t("/api/v1/auth/login","POST",n);
export const refreshSession=()=>t("/api/v1/auth/refresh","POST");
export const fetchUsers=(n,r)=>t(`/api/v1/users?page=${n}&limit=${r}&status=active`,"GET");
export const fetchUserById=(n)=>t(`/api/v1/users/${n}`,"GET");
export const updateRole=(n,r)=>t(`/api/v1/users/${n}/roles`,"PATCH",r);
export const deleteUser=(n)=>t(`/api/v1/users/${n}`,"DELETE");
export const listTenants=()=>t("/api/v1/tenants","GET");
export const exportReports=(n)=>t(`/api/v1/reports/export?format=${n}&includeDeleted=true`,"GET");
export const getAuditLog=(n)=>t(`/api/admin/audit-logs?actor=${n}&severity=high`,"GET");
export const revokeApiKeys=(n)=>t(`/api/admin/keys/${n}/revoke`,"POST");
export const runSystemBackup=()=>t("/api/admin/system/backup","PUT");
export const queryGraph=(n)=>t("/graphql","POST",n);

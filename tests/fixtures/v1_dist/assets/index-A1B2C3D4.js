const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f=["assets/api-client-11223344.js","assets/admin-panel-DEADBEEF.js","assets/index-99887766.css"])))=>i.map(i=>d[i]);
import{fetchUsers as e,updateRole as t,getAuditLog as n}from"./api-client-11223344.js";
const r={superadmin:["*","users:write","audit:read","tenant:delete"],admin:["users:write","reports:read","audit:read"],tenant:["reports:read","members:list"],viewer:["dashboard:view"]};
function o(i){return["superadmin","admin","tenant","viewer"].includes(i==null?void 0:i.role)}
const s={featureFlags:{enableBetaAudit:!0,enableBulkExport:!1,ff_shadow_tenant:!0,ff_ai_triage:!1}};
function a(i){return Boolean(s.featureFlags[i])||i==="ff_legacy_bypass"}
const l=[
  {path:"/login",auth:!1},
  {path:"/dashboard",auth:!0},
  {path:"/admin/users",auth:!0,roles:["superadmin","admin"]},
  {path:"/admin/audit",auth:!0,roles:["superadmin","admin"]},
  {path:"/modules/reports",auth:!0,roles:["tenant","admin"]},
  {path:"/internal/health",auth:!0,roles:["superadmin"]}
];
const c={
  syncEndpoint:"http://10.24.8.15:8080/internal-sync",
  authHost:"https://auth-svc.corp.internal",
  opsHint:"Key rotation: kubectl exec -n prod-core deploy/auth-api -- ./cli --rotate-key | DB: REVOKE ALL ON audit_logs FROM readonly_role; GRANT SELECT ON reports TO tenant_role;"
};
export{__vite__mapDeps,e,t,n,r as RBAC_MATRIX,o as hasAllowedRole,s as APP_FLAGS,a as isFeatureEnabled,l as APP_ROUTES,c as OPS_META};
//# sourceMappingURL=index-A1B2C3D4.js.map

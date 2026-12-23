const __vite__mapDeps=(m,g=__vite__mapDeps,k=(g.f||(g.f=["assets/api-client-22334455.js","assets/admin-panel-DEADBEEF.js","assets/ui-button-55667788.js","assets/index-99887766.css"])))=>m.map(m=>k[m]);
import{fetchUsers as p,updateRole as q,getAuditLog as u}from"./api-client-22334455.js";
import{renderButton as _b}from"./ui-button-55667788.js";
const v={superadmin:["*","users:write","audit:read","tenant:delete"],admin:["users:write","reports:read","audit:read"],tenant:["reports:read","members:list"],viewer:["dashboard:view"]};
function w(m){return["superadmin","admin","tenant","viewer"].includes(m==null?void 0:m.role)}
const x={featureFlags:{enableBetaAudit:!0,enableBulkExport:!1,ff_shadow_tenant:!0,ff_ai_triage:!1}};
function y(m){return Boolean(x.featureFlags[m])||m==="ff_legacy_bypass"}
const z=[
  {path:"/login",auth:!1},
  {path:"/dashboard",auth:!0},
  {path:"/admin/users",auth:!0,roles:["superadmin","admin"]},
  {path:"/admin/audit",auth:!0,roles:["superadmin","admin"]},
  {path:"/modules/reports",auth:!0,roles:["tenant","admin"]},
  {path:"/internal/health",auth:!0,roles:["superadmin"]}
];
const j={
  syncEndpoint:"http://10.24.8.15:8080/internal-sync",
  authHost:"https://auth-svc.corp.internal",
  opsHint:"Key rotation: kubectl exec -n prod-core deploy/auth-api -- ./cli --rotate-key | DB: REVOKE ALL ON audit_logs FROM readonly_role; GRANT SELECT ON reports TO tenant_role;"
};
export{__vite__mapDeps,p,q,u,_b,v as RBAC_MATRIX,w as hasAllowedRole,x as APP_FLAGS,y as isFeatureEnabled,z as APP_ROUTES,j as OPS_META};
//# sourceMappingURL=index-E5F6G7H8.js.map

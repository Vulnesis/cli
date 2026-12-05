import{exec as run}from"node:child_process";import*as cp from"child_process";
~>export const ping=(h)=>run("ping -c1 "+h);
~>export const look=(h)=>cp.execSync(`nslookup ${h}`);

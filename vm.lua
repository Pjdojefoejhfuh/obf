__HEADER__

return setmetatable({
[85]=vector.create,[125]=buffer.readstring,[99]=string.byte,[57]=string.char,[118]=string.find,[86]=string.pack,[19]=string.unpack,[22]=table.concat,[25]=bit32.bor,[45]=typeof,[1]=table.move,[42]=table.create,[16]=buffer.writei8,[59]=buffer.readi8,[80]=buffer.readu32,[47]=buffer.writebits,[121]=table.insert,[101]=string.sub,[123]=string.rep,[72]=math.floor,[0]=buffer.create,
I={__SEED1__,__SEED1__,__R1__,__R2__},Is={},ps={},ys={},__LPH__="LPH!15.2",
__DECOY_FIELDS__,
__CHUNK_FIELDS__,
__ENTRY__=function(self)
return function(...)
local _AT=__PROFILE__;
if _AT then
local _rok=typeof and typeof(game)=="Instance" and typeof(Instance)=="function" and typeof(Path2DControlPoint)=="function" and typeof(UDim2)=="function";
if _rok then
local _aok=pcall(function()
if islclosure and not islclosure(print) then error("islclosure",0) end;
if debug and debug.info and debug.info(print,"s")~="[C]" then error("debug.info",0) end;
local gui=Instance.new("ScreenGui");
local fr=Instance.new("Frame");
fr.Position=UDim2.new(_AT.position[1],_AT.position[2],_AT.position[3],_AT.position[4]);
fr.Size=UDim2.new(_AT.size[1],_AT.size[2],_AT.size[3],_AT.size[4]);
fr.Parent=gui;
local cv=Instance.new("Path2D"); cv.Parent=fr;
local pts={};
for _,seg in ipairs(_AT.controlPoints) do pts[#pts+1]=Path2DControlPoint.new(UDim2.new(seg[1][1],seg[1][2],seg[1][3],seg[1][4]),UDim2.new(seg[2][1],seg[2][2],seg[2][3],seg[2][4]),UDim2.new(seg[3][1],seg[3][2],seg[3][3],seg[3][4])) end;
cv:SetControlPoints(pts);
for _,q in ipairs(_AT.queries) do local v=cv[q.method](cv,q.t); if v==nil then error("curve-query",0) end end;
gui:Destroy();
local par=Instance.new("Folder"); local kid=Instance.new("Folder"); par:Destroy();
if kid.Parent~=nil or par:WaitForChild(_AT.folderName,0)~=nil then error("folder-lifecycle",0) end;
kid:Destroy();
end);
if not _aok then self.I[1]=self.I[1]+1 end; -- fail closed: tamper corrupts the decode seed
end;
end;
local _A="__ALPHABET__";
local _rev={};for _i=1,#_A do _rev[string.byte(_A,_i)]=_i-1 end;
local function _dec(_s,_seed)
local _o={};local _n=1;local _st=_seed;
for _i=1,#_s,2 do
_st=(_st*48271+289613977)%2147483647;
_o[_n]=string.char(bit32.bxor(_rev[string.byte(_s,_i)]*92+_rev[string.byte(_s,_i+1)],_st%256));
_n=_n+1;
end;
return table.concat(_o)
end;
local _ks={__KEYS__};
local _ps={};for _i=1,#_ks do _ps[_i]=self[_ks[_i]] end;
local _src=_dec(table.concat(_ps),self.I[1]);
local _ld=loadstring or load;
return _ld(_src)(...)
end
end
},{}):__ENTRY__()(...)

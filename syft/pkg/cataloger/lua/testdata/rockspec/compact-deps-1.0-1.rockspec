package = "baz"
version = "1.0-1"
source = {
   url = "git+https://github.com/example/baz.git"
}
description = {
   summary = "an example rock with compact dependency constraints",
   homepage = "https://github.com/example/baz",
   license = "MIT"
}
dependencies = {
   "lua>=5.1, <5.5",
   "luafilesystem~>1.8",
   "penlight==1.13.1",
   "lpeg"
}
build = {
   type = "builtin",
   modules = {
      baz = "src/baz.lua"
   }
}

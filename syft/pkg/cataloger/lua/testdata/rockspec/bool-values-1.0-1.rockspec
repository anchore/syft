rockspec_format = "3.0"
package = "bar"
version = "1.0-1"
source = {
   url = "git+https://github.com/example/bar.git",
   tag = "v1.0"
}
description = {
   summary = "an example rock using boolean values",
   homepage = "https://github.com/example/bar",
   license = "MIT"
}
dependencies = {
   "lua >= 5.1"
}
test = {
   type = "busted",
   flags = { "--verbose" }
}
deploy = {
   wrap_bin_scripts = false
}
build = {
   type = "builtin",
   modules = {
      bar = "src/bar.lua"
   }
}

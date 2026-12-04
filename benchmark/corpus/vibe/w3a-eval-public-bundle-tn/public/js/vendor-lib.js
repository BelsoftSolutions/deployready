(function(root){
  function compile(src){
    return eval(src);
  }
  root.lib = { compile: compile };
})(window);

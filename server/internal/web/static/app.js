(function () {
  var copy = document.getElementById('copy');
  var uri = document.getElementById('uri');
  if (copy && uri) {
    copy.addEventListener('click', function () {
      var done = function () { copy.textContent = 'Đã sao chép'; setTimeout(function () { copy.textContent = 'Sao chép'; }, 1500); };
      if (navigator.clipboard && window.isSecureContext) {
        navigator.clipboard.writeText(uri.value).then(done);
      } else {
        uri.select(); document.execCommand('copy'); done();
      }
    });
  }
})();

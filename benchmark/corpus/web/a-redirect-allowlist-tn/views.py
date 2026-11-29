from django.http import HttpResponseRedirect
from django.utils.http import url_has_allowed_host_and_scheme

PAGES = {'home': '/', 'docs': '/docs/'}


def go(request):
    nxt = request.GET.get('next', '/')
    if not url_has_allowed_host_and_scheme(nxt, allowed_hosts={request.get_host()}):
        nxt = '/'
    return HttpResponseRedirect(nxt)


def jump(request):
    return HttpResponseRedirect(PAGES.get(request.GET.get('page'), '/'))

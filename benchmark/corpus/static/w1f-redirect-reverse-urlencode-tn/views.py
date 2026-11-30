from urllib.parse import urlencode
from django.shortcuts import redirect
from django.urls import reverse


def item_list(request, slug):
    if request.method == 'POST':
        query = {}
        term = (request.POST.get('q') or '').strip()
        if term:
            query['q'] = term
        target = reverse('items:list', kwargs={'slug': slug})
        if query:
            target = f'{target}?{urlencode(query)}'
        return redirect(target)

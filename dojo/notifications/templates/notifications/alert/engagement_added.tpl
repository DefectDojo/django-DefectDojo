{% load i18n %}{% blocktranslate trimmed with eng_name=engagement.name eng_product=engagement.product %}
The engagement "{{ eng_name }}" was created for {{ eng_product }}.
{% endblocktranslate %}
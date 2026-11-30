import json
from time import sleep

from pydantic import ValidationError
from requests import exceptions as req_exceptions

from connectors.core.connector import ConnectorError, get_logger

from .constant import (
    ADVANCED_HUNTING,
    ALERT,
    ALERT_CLASSIFICATION,
    ALERT_STATUS,
    CLASSIFICATION,
    DEFAULT_RETRY_AFTER,
    DETERMINATION,
    INCIDENT,
    MAX_RETRY_AFTER,
    MAX_THROTTLE_RETRIES,
    STATUS,
)
from .microsoft_api_auth import MicrosoftAuth, check
from .typed.microsoft_graph_api_security import (
    ExecuteApiRequestIn,
    GetAlertIn,
    AddAlertCommentIn,
    GetAlertsIn,
    GetIncidentIn,
    GetIncidentsIn,
    RunHuntingIn,
    UpdateAlertIn,
    UpdateIncidentIn,
)

logger = get_logger('microsoft-graph-api-security-v2')

MAX_PAGES = 500
REQUEST_TIMEOUT = 120


def _parse(model, params):
    """Validate an operation's parameters before any network call.

    Only the field location and the rule are reported, never the submitted value.
    """
    try:
        return model.model_validate(params or {})
    except ValidationError as err:
        problems = ['{0}: {1}'.format('.'.join(str(p) for p in e['loc']) or 'input', e['msg'])
                    for e in err.errors()]
        raise ConnectorError('Invalid input: ' + '; '.join(problems))


def _graph_error(response):
    try:
        graph_error = response.json().get('error', {})
        message = graph_error.get('message') or response.reason
        code = graph_error.get('code') or 'Unknown'
    except ValueError:
        message, code = response.reason, 'NonJSONResponse'
    return 'Microsoft Graph Error | Status={0} | Code={1} | Message={2}'.format(
        response.status_code, code, message)


def _retry_after(response):
    try:
        seconds = int(response.headers.get('Retry-After', DEFAULT_RETRY_AFTER))
    except (TypeError, ValueError):
        seconds = DEFAULT_RETRY_AFTER
    return min(max(seconds, 1), MAX_RETRY_AFTER)


_MISSING_SCOPE_MARKERS = ('required scopes are missing', 'does not contain valid permissions',
                          'required roles are missing', 'missing application roles')


def _names_missing_scopes(response):
    """True for a 403 that says the token lacks a scope or role (a token obtained before a consent change)."""
    if response.status_code != 403:
        return False
    text = (response.text or '').lower()
    return any(marker in text for marker in _MISSING_SCOPE_MARKERS)


def graph_request(method, path, config, connector_info, params=None, body=None, absolute=False):
    """One Graph call with the connector's auth.

    - 401, or a 403 naming missing scopes/roles: the cached token is dropped and the call is retried once
      with a fresh one (a token obtained before a consent change lacks the new permission until it expires).
    - 429: retried up to MAX_THROTTLE_RETRIES times, honouring Retry-After.
    - Absolute URLs (paging links) must stay on the configured Graph host, so the
      bearer token never leaves for another host.
    """
    ms = MicrosoftAuth(config)
    url = path if absolute else ms.host + path
    if absolute and not url.startswith(ms.host + '/'):
        raise ConnectorError('Refusing to follow a paging link outside the Graph host')
    refreshed = False
    throttled = 0
    while True:
        session = ms.get_session(config, connector_info)
        headers = {}
        if body is not None:
            headers['Content-Type'] = 'application/json'
        if params and '$count' in params:
            headers['ConsistencyLevel'] = 'eventual'
        try:
            response = session.request(method, url, params=None if absolute else params,
                                       json=body, headers=headers, verify=ms.verify_ssl,
                                       timeout=REQUEST_TIMEOUT)
        except req_exceptions.SSLError:
            raise ConnectorError('An SSL error occurred')
        except req_exceptions.ConnectionError:
            raise ConnectorError('A connection error occurred')
        except req_exceptions.Timeout:
            raise ConnectorError('The request timed out')
        except req_exceptions.RequestException:
            raise ConnectorError('There was an error while handling the request')

        if (response.status_code == 401 or _names_missing_scopes(response)) and not refreshed:
            refreshed = True
            config.pop('accessToken', None)
            logger.info('Graph answered %s; refreshing the access token once', response.status_code)
            continue
        if response.status_code == 429 and throttled < MAX_THROTTLE_RETRIES:
            throttled += 1
            delay = _retry_after(response)
            logger.warning('Graph throttled the request (429); retry %s in %s s', throttled, delay)
            sleep(delay)
            continue
        if response.status_code in (200, 201, 202, 204):
            return response.json() if response.content else True
        message = _graph_error(response)
        logger.error(message)
        raise ConnectorError(message)


def _collect_pages(first, config, connector_info):
    """Follow @odata.nextLink to the end and merge the ``value`` arrays."""
    result = dict(first)
    result['value'] = list(first.get('value', []))
    link = first.get('@odata.nextLink')
    seen = set()
    pages = 1
    while link:
        if link in seen or pages >= MAX_PAGES:
            raise ConnectorError('Paging stopped: a link repeated or the page limit was reached')
        seen.add(link)
        page = graph_request('GET', link, config, connector_info, absolute=True)
        pages += 1
        result['value'].extend(page.get('value', []))
        link = page.get('@odata.nextLink')
    result.pop('@odata.nextLink', None)
    return result


def _csv(value):
    return [item.strip() for item in value.split(',') if item.strip()] if value else None


def _clean(payload):
    return {k: v for k, v in payload.items() if v not in (None, '', [])}


def get_security_incidents(config, params, connector_info):
    inp = _parse(GetIncidentsIn, params)
    query = _clean({
        '$skip': inp.skip,
        '$filter': inp.filter,
        '$orderby': inp.orderBy,
        '$top': None if inp.getAllRecords or not inp.top else min(inp.top, 50),
        '$count': 'true' if inp.includeCount else None,
        '$expand': 'alerts' if inp.expandAlerts else None,
    })
    response = graph_request('GET', INCIDENT, config, connector_info, params=query or None)
    if inp.getAllRecords:
        return _collect_pages(response, config, connector_info)
    return response


def get_security_incident(config, params, connector_info):
    inp = _parse(GetIncidentIn, params)
    query = {'$expand': 'alerts'} if inp.expandAlerts else None
    return graph_request('GET', '{0}/{1}'.format(INCIDENT, inp.incidentID), config, connector_info,
                         params=query)


def update_security_incident(config, params, connector_info):
    inp = _parse(UpdateIncidentIn, params)
    payload = _clean({
        'status': STATUS.get(inp.status) if inp.status else None,
        'assignedTo': inp.assignedTo,
        'classification': CLASSIFICATION.get(inp.classification) if inp.classification else None,
        'determination': DETERMINATION.get(inp.determination) if inp.determination else None,
        'customTags': _csv(inp.customTags),
        'resolvingComment': inp.resolvingComment,
    })
    if not payload:
        raise ConnectorError('Nothing to update: set at least one field besides the incident ID')
    return graph_request('PATCH', '{0}/{1}'.format(INCIDENT, inp.incidentID), config, connector_info,
                         body=payload)


def get_security_alerts(config, params, connector_info):
    inp = _parse(GetAlertsIn, params)
    query = _clean({
        '$top': None if inp.getAllRecords or not inp.top else inp.top,
        '$skip': inp.skip,
        '$filter': inp.filter,
        '$count': 'true' if inp.includeCount else None,
    })
    response = graph_request('GET', ALERT, config, connector_info, params=query or None)
    if inp.getAllRecords:
        return _collect_pages(response, config, connector_info)
    return response


def get_security_alert(config, params, connector_info):
    inp = _parse(GetAlertIn, params)
    return graph_request('GET', '{0}/{1}'.format(ALERT, inp.alertID), config, connector_info)


def update_security_alert(config, params, connector_info):
    inp = _parse(UpdateAlertIn, params)
    payload = _clean({
        'status': ALERT_STATUS.get(inp.status) if inp.status else None,
        'assignedTo': inp.assignedTo,
        'classification': ALERT_CLASSIFICATION.get(inp.classification) if inp.classification else None,
        'determination': DETERMINATION.get(inp.determination) if inp.determination else None,
    })
    if not payload:
        raise ConnectorError('Nothing to update: set at least one field besides the alert ID')
    return graph_request('PATCH', '{0}/{1}'.format(ALERT, inp.alertID), config, connector_info,
                         body=payload)


def add_alert_comment(config, params, connector_info):
    inp = _parse(AddAlertCommentIn, params)
    return graph_request('POST', '{0}/{1}/comments'.format(ALERT, inp.alertID), config, connector_info,
                         body={'@odata.type': 'microsoft.graph.security.alertComment',
                               'comment': inp.comment})


def run_advanced_hunting(config, params, connector_info):
    inp = _parse(RunHuntingIn, params)
    return graph_request('POST', ADVANCED_HUNTING, config, connector_info,
                         body={'Query': inp.query})


def execute_api_request(config, params, connector_info):
    inp = _parse(ExecuteApiRequestIn, params)
    body = inp.body
    if isinstance(body, str):
        try:
            body = json.loads(body)
        except ValueError:
            raise ConnectorError('Body must be valid JSON')
    return graph_request(inp.method, inp.endpoint, config, connector_info,
                         params=inp.params or None, body=body)


PICK_PAGE = 50
PICK_USER_PAGE = 999


def _labelled(response, label_key):
    """'Label [id]' for each entity, so the dropdown shows a name and submits the id."""
    values = response.get('value', []) if isinstance(response, dict) else []
    return ['{0} [{1}]'.format(item.get(label_key) or item['id'], item['id'])
            for item in values if isinstance(item, dict) and item.get('id')]


def list_incident_choices(config, params, connector_info):
    """Dropdown source for the incident ID fields: the most recently updated incidents."""
    response = graph_request('GET', INCIDENT, config, connector_info,
                             params={'$top': PICK_PAGE, '$orderby': 'lastUpdateDateTime desc'})
    return _labelled(response, 'displayName')


def list_alert_choices(config, params, connector_info):
    """Dropdown source for the alert ID fields: the first page of alerts (alerts_v2)."""
    response = graph_request('GET', ALERT, config, connector_info, params={'$top': PICK_PAGE})
    return _labelled(response, 'title')


def list_assignable_users(config, params, connector_info):
    """Dropdown source for Assigned To: the tenant's user principal names (one page)."""
    response = graph_request('GET', '/v1.0/users', config, connector_info,
                             params={'$select': 'userPrincipalName', '$top': PICK_USER_PAGE})
    values = response.get('value', []) if isinstance(response, dict) else []
    names = {u.get('userPrincipalName') for u in values if isinstance(u, dict) and u.get('userPrincipalName')}
    return sorted(names, key=str.lower)


def _check_health(config, connector_info):
    if check(config, connector_info):
        get_security_incidents(config, {'top': 1}, connector_info=connector_info)
        return True
    return False


operations = {
    'get_security_incidents': get_security_incidents,
    'get_security_incident': get_security_incident,
    'update_security_incident': update_security_incident,
    'get_security_alerts': get_security_alerts,
    'get_security_alert': get_security_alert,
    'update_security_alert': update_security_alert,
    'add_alert_comment': add_alert_comment,
    'run_advanced_hunting': run_advanced_hunting,
    'execute_api_request': execute_api_request,
    'list_incident_choices': list_incident_choices,
    'list_alert_choices': list_alert_choices,
    'list_assignable_users': list_assignable_users,
}

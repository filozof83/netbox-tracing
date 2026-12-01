from dcim.models import Device, FrontPort, Interface, RearPort
from netbox.views import generic
from utilities.views import ViewTab, register_model_view

from . import tracer


def _cabled(obj):
    return bool(obj.cable_id) or bool(getattr(obj, 'wireless_link_id', None))


class _PortTracingView(generic.ObjectView):
    template_name = 'netbox_tracing/port_tracing.html'
    additional_permissions = ['dcim.view_cable']
    tab = ViewTab(label='Tracing', weight=1400, permission='dcim.view_cable',
                  visible=_cabled)

    def get_extra_context(self, request, instance):
        return tracer.port_context(instance)


@register_model_view(Interface, 'tracing', path='tracing')
class InterfaceTracingView(_PortTracingView):
    queryset = Interface.objects.all()


@register_model_view(FrontPort, 'tracing', path='tracing')
class FrontPortTracingView(_PortTracingView):
    queryset = FrontPort.objects.all()


@register_model_view(RearPort, 'tracing', path='tracing')
class RearPortTracingView(_PortTracingView):
    queryset = RearPort.objects.all()


def _device_visible(device):
    return device.frontports.exists() or device.interfaces.filter(cable__isnull=False).exists()


@register_model_view(Device, 'tracing', path='tracing')
class DeviceTracingView(generic.ObjectView):
    queryset = Device.objects.all()
    template_name = 'netbox_tracing/device_tracing.html'
    additional_permissions = ['dcim.view_cable']
    tab = ViewTab(label='Tracing', weight=1400, permission='dcim.view_cable',
                  visible=_device_visible)

    def get_extra_context(self, request, instance):
        return tracer.device_context(instance)
